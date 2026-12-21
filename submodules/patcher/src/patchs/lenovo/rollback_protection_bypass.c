#include "patchs/lenovo/rollback_protection_bypass.h"
#include "arm64_inst/utils.h"
#include <string.h>

/* AVB and TZ rollback protection bypass.
 *
 * This patch covers four rollback channels:
 *   1. force the AVB image-vs-stored rollback comparison to its accept path
 *   2. replace ReadRollbackIndex with a success stub returning stored index 0
 *   3. replace WriteRollbackIndex with a success-return stub
 *   4. suppress both TZ rollback-version update SIPs with fake success
 *
 * All sites must be located before any instruction is changed.
 */
#define RBP_EXPECTED_PATCHES ROLLBACK_PROTECTION_EXPECTED_PATCHES
#define RBP_MOV_W0_WZR 0x2A1F03E0u
#define RBP_RET_X30 0xD65F03C0u
#define RBP_MOV_X0_XZR 0xAA1F03E0u
#define RBP_STR_XZR_X2 0xF900005Fu

static bool rbp_is_cmp_x_reg(uint32_t raw) {
    return (raw & 0xFFE0FC1Fu) == 0xEB00001Fu;
}

static bool rbp_is_b_cs(uint32_t raw) {
    return (raw & 0xFF00001Fu) == 0x54000002u;
}

static uint32_t rbp_b_from_b_cond(uint32_t raw) {
    int32_t imm19 = (int32_t)((raw >> 5) & 0x7FFFFu);
    if (imm19 & 0x40000)
        imm19 |= ~0x7FFFF;
    return 0x14000000u | ((uint32_t)imm19 & 0x03FFFFFFu);
}

static bool rbp_is_sub_sp_sp_imm(uint32_t raw) {
    return (raw & 0xFFC003FFu) == 0xD10003FFu;
}

static bool rbp_is_add_x_sp_imm(uint32_t raw, uint8_t rd) {
    return (raw & 0xFFC003FFu) == (0x910003E0u | rd);
}

static bool rbp_is_cbz_x0(uint32_t raw) {
    return (raw & 0xFF00001Fu) == 0xB4000000u;
}

static uint32_t rbp_read_u32_unaligned(const char* buffer, int32_t off) {
    return (uint8_t)buffer[off]
         | ((uint8_t)buffer[off + 1] << 8)
         | ((uint8_t)buffer[off + 2] << 16)
         | ((uint8_t)buffer[off + 3] << 24);
}

static int32_t rbp_detect_pe_image_delta(const char* buffer, int32_t size) {
    static const char* cached_buffer = 0;
    static int32_t cached_size = 0;
    static int32_t cached_delta = 0;

    if (cached_buffer == buffer && cached_size == size)
        return cached_delta;

    cached_buffer = buffer;
    cached_size = size;
    cached_delta = 0;

    if (size < 0x44)
        return 0;

    int32_t limit = size - 0x44;
    if (limit > 0x1000) limit = 0x1000;

    for (int32_t off = 0; off <= limit; ++off) {
        if (buffer[off] != 'M' || buffer[off + 1] != 'Z')
            continue;

        uint32_t pe_rel = rbp_read_u32_unaligned(buffer, off + 0x3c);
        int64_t pe_sig = (int64_t)off + (int64_t)pe_rel;
        if (pe_sig < 0 || pe_sig + 4 > size)
            continue;

        if (buffer[pe_sig] == 'P'
            && buffer[pe_sig + 1] == 'E'
            && buffer[pe_sig + 2] == 0
            && buffer[pe_sig + 3] == 0) {
            cached_delta = off;
            return cached_delta;
        }
    }

    return 0;
}

static int64_t rbp_calc_adrl_file_offset(const char* buffer, int32_t size,
                                         int32_t adrp_off,
                                         uint64_t load_base) {
    DecodedInst d0 = decode_at(buffer, adrp_off);
    DecodedInst d1 = decode_at(buffer, adrp_off + 4);

    if (d0.type != INST_ADRP) return -1;
    if (d1.type != INST_ADD_X_IMM) return -1;
    if (d1.rt != d0.rt || d1.rn != d0.rt) return -1;

    int32_t image_delta = rbp_detect_pe_image_delta(buffer, size);
    int64_t image_off = (int64_t)adrp_off - image_delta;
    if (image_off < 0) return -1;

    uint64_t pc      = load_base + (uint64_t)image_off;
    uint64_t page_pc = pc & ~0xFFFull;
    uint64_t target_va = (uint64_t)((int64_t)page_pc + d0.simm) + d1.imm;
    return (int64_t)(target_va - load_base) + image_delta;
}

static int32_t rbp_find_string_offset(const char* buffer, int32_t size,
                                      const char* needle) {
    int32_t len = (int32_t)strlen(needle);
    if (len == 0 || size < len)
        return -1;
    for (int32_t off = 0; off <= size - len; ++off)
        if (memcmp(buffer + off, needle, len) == 0)
            return off;
    return -1;
}

static int32_t rbp_find_rollback_compare_branch(const char* buffer,
                                                int32_t size) {
    static const char msg[] =
        ": Image rollback index is less than the stored rollback index.";
    int32_t msg_off = rbp_find_string_offset(buffer, size, msg);
    int32_t found = -1;
    int32_t count = 0;

    if (msg_off < 0)
        return -1;

    for (int32_t xref = 0; xref <= size - 8; xref += 4) {
        if (rbp_calc_adrl_file_offset(buffer, size, xref, 0) != msg_off)
            continue;

        int32_t start = xref - 0x60;
        if (start < 4) start = 4;
        for (int32_t br = xref - 4; br >= start; br -= 4) {
            if (!rbp_is_b_cs(read_instr(buffer, br)))
                continue;
            if (!rbp_is_cmp_x_reg(read_instr(buffer, br - 4)))
                continue;
            found = br;
            count++;
            break;
        }
    }

    return count == 1 ? found : -1;
}

static int32_t rbp_find_rollback_index_start(const char* buffer,
                                             int32_t size,
                                             const char* msg) {
    int32_t msg_off = rbp_find_string_offset(buffer, size, msg);
    int32_t found = -1;
    int32_t count = 0;

    if (msg_off < 0)
        return -1;

    for (int32_t xref = 0; xref <= size - 8; xref += 4) {
        if (rbp_calc_adrl_file_offset(buffer, size, xref, 0) != msg_off)
            continue;

        int32_t start = xref - 0xA0;
        if (start < 0) start = 0;
        for (int32_t off = xref; off >= start; off -= 4) {
            if (read_instr(buffer, off) != 0xD503233Fu)
                continue;
            if (!rbp_is_sub_sp_sp_imm(read_instr(buffer, off + 4)))
                continue;
            found = off;
            count++;
            break;
        }
    }

    return count == 1 ? found : -1;
}

static int32_t rbp_find_write_rollback_index_start(const char* buffer,
                                                   int32_t size) {
    static const char msg[] =
        "WriteRollbackIndex Location %d, RollbackIndex %d";
    return rbp_find_rollback_index_start(buffer, size, msg);
}

static int32_t rbp_find_read_rollback_index_start(const char* buffer,
                                                  int32_t size) {
    static const char msg[] =
        "ReadRollbackIndex Location %d, RollbackIndex %d";
    return rbp_find_rollback_index_start(buffer, size, msg);
}

static int32_t rbp_find_tz_rollback_update_blr(const char* buffer,
                                               int32_t size,
                                               uint32_t mov_id,
                                               uint32_t movk_id) {
    int32_t found = -1;
    int32_t count = 0;

    for (int32_t off = 0; off <= size - 36; off += 4) {
        if (read_instr(buffer, off) != mov_id)
            continue;
        if (!rbp_is_add_x_sp_imm(read_instr(buffer, off + 4), 3))
            continue;
        if (!rbp_is_add_x_sp_imm(read_instr(buffer, off + 8), 4))
            continue;
        if (read_instr(buffer, off + 12) != movk_id)
            continue;
        if (read_instr(buffer, off + 16) != 0x2A1F03E2u)
            continue;

        int32_t vtable_load_off = off + 20;
        DecodedInst context_load = decode_at(buffer, vtable_load_off);
        if (context_load.type == INST_LDR_X_IMM
            && context_load.rt == 0 && context_load.rn != 31)
            vtable_load_off += 4;

        if (read_instr(buffer, vtable_load_off) != 0xF9401C08u)
            continue;
        int32_t blr_off = vtable_load_off + 4;
        if (read_instr(buffer, blr_off) != 0xD63F0100u)
            continue;
        if (!rbp_is_cbz_x0(read_instr(buffer, blr_off + 4)))
            continue;

        found = blr_off;
        count++;
    }

    return count == 1 ? found : -1;
}

int32_t patch_rollback_protection_bypass(char* buffer, int32_t size) {
    int32_t compare_br = rbp_find_rollback_compare_branch(buffer, size);
    int32_t read_fn = rbp_find_read_rollback_index_start(buffer, size);
    int32_t write_fn = rbp_find_write_rollback_index_start(buffer, size);
    int32_t scm_ab_blr = rbp_find_tz_rollback_update_blr(
        buffer, size, 0x52802201u, 0x72A64001u);
    int32_t scm_legacy_blr = rbp_find_tz_rollback_update_blr(
        buffer, size, 0x528023C1u, 0x72A04001u);

    if (compare_br < 0 || read_fn < 0 || write_fn < 0
        || scm_ab_blr < 0 || scm_legacy_blr < 0) {
        printf("rollback bypass: incomplete locator "
               "compare=0x%X read=0x%X write=0x%X scm_ab=0x%X "
               "scm_legacy=0x%X, skipping\n",
               compare_br, read_fn, write_fn, scm_ab_blr, scm_legacy_blr);
        return 0;
    }

    printf("rollback bypass: compare B.CS @ 0x%X 0x%08X -> B\n",
           compare_br, read_instr(buffer, compare_br));
    write_instr(buffer, compare_br,
                rbp_b_from_b_cond(read_instr(buffer, compare_br)));

    printf("rollback bypass: ReadRollbackIndex @ 0x%X -> 0\n",
           read_fn);
    write_instr(buffer, read_fn, RBP_STR_XZR_X2);
    write_instr(buffer, read_fn + 4, RBP_MOV_W0_WZR);
    write_instr(buffer, read_fn + 8, RBP_RET_X30);

    printf("rollback bypass: WriteRollbackIndex @ 0x%X -> success\n",
           write_fn);
    write_instr(buffer, write_fn, RBP_MOV_W0_WZR);
    write_instr(buffer, write_fn + 4, RBP_RET_X30);

    printf("rollback bypass: TZ AB update BLR @ 0x%X -> success\n",
           scm_ab_blr);
    write_instr(buffer, scm_ab_blr, RBP_MOV_X0_XZR);

    printf("rollback bypass: TZ legacy update BLR @ 0x%X -> success\n",
           scm_legacy_blr);
    write_instr(buffer, scm_legacy_blr, RBP_MOV_X0_XZR);

    return RBP_EXPECTED_PATCHES;
}
