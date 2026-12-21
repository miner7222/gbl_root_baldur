#include "patchs/lenovo/set_active_lock_bypass.h"
#include "arm64_inst/utils.h"
#include <string.h>

/* Allow `fastboot --set-active` while the device is locked.
 *
 * The stock command rejects slot changes in the user-build locked state:
 *   FastbootFail("Slot Change is not allowed in Lock State");
 * The refusal block is reached through one conditional branch just before
 * the error string reference. Locate the string, its ADRP+ADD xref, and the
 * conditional branch whose straight-line target block falls through to that
 * reference. NOP the branch so locked and unlocked builds take the same slot
 * validation path; the merging-state check stays intact.
 */
#define SAL_SEARCH_BYTES 0x180
#define SAL_BLOCK_BYTES  0x60

static uint32_t sal_read_u32_unaligned(const char* buffer, int32_t off) {
    return (uint8_t)buffer[off]
         | ((uint8_t)buffer[off + 1] << 8)
         | ((uint8_t)buffer[off + 2] << 16)
         | ((uint8_t)buffer[off + 3] << 24);
}

static int32_t sal_detect_pe_image_delta(const char* buffer, int32_t size) {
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

        uint32_t pe_rel = sal_read_u32_unaligned(buffer, off + 0x3c);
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

static int64_t sal_calc_adrl_file_offset(const char* buffer, int32_t size,
                                         int32_t adrp_off,
                                         uint64_t load_base) {
    DecodedInst d0 = decode_at(buffer, adrp_off);
    DecodedInst d1 = decode_at(buffer, adrp_off + 4);

    if (d0.type != INST_ADRP) return -1;
    if (d1.type != INST_ADD_X_IMM) return -1;
    if (d1.rt != d0.rt || d1.rn != d0.rt) return -1;

    int32_t image_delta = sal_detect_pe_image_delta(buffer, size);
    int64_t image_off = (int64_t)adrp_off - image_delta;
    if (image_off < 0) return -1;

    uint64_t pc      = load_base + (uint64_t)image_off;
    uint64_t page_pc = pc & ~0xFFFull;
    uint64_t target_va = (uint64_t)((int64_t)page_pc + d0.simm) + d1.imm;
    return (int64_t)(target_va - load_base) + image_delta;
}

static int32_t sal_find_string_offset(const char* buffer, int32_t size,
                                      const char* needle) {
    int32_t len = (int32_t)strlen(needle);
    if (len == 0 || size < len)
        return -1;
    for (int32_t off = 0; off <= size - len; ++off)
        if (memcmp(buffer + off, needle, len) == 0)
            return off;
    return -1;
}

static bool sal_is_b_cond_instr(uint32_t raw) {
    return (raw & 0xFF000010u) == 0x54000000u;
}

static bool sal_is_cbz_cbnz_instr(uint32_t raw) {
    return (raw & 0x7E000000u) == 0x34000000u;
}

static int32_t sal_imm19_branch_target(int32_t from, uint32_t raw) {
    int32_t imm19 = (int32_t)((raw >> 5) & 0x7FFFFu);
    if (imm19 & 0x40000)
        imm19 |= ~0x7FFFF;
    return from + (imm19 << 2);
}

static bool sal_block_falls_through_to(const char* buffer, int32_t start,
                                       int32_t limit) {
    if (start < 0 || limit < start || limit - start > 0x40)
        return false;
    for (int32_t off = start; off < limit; off += 4) {
        uint32_t raw = read_instr(buffer, off);
        if ((raw & 0xFC000000u) == 0x14000000u)
            return false;
        if (raw == 0xD65F03C0u || (raw & 0xFFFFFC1Fu) == 0xD61F0000u)
            return false;
    }
    return true;
}

int32_t patch_set_active_lock_bypass(char* buffer, int32_t size) {
    static const char msg[] =
        "Slot Change is not allowed in Lock State";
    int32_t msg_off = sal_find_string_offset(buffer, size, msg);
    int32_t xref = -1;
    int32_t xref_count = 0;
    int32_t br = -1;
    int32_t br_count = 0;

    if (msg_off < 0) {
        printf("set-active lock bypass: message not present, "
               "skipping\n");
        return 0;
    }

    for (int32_t off = 0; off + 8 <= size; off += 4) {
        if (decode_at(buffer, off).type != INST_ADRP)
            continue;
        if (sal_calc_adrl_file_offset(buffer, size, off, 0) != msg_off)
            continue;
        xref = off;
        xref_count++;
    }
    if (xref_count != 1) {
        printf("set-active lock bypass: xref count %d "
               "(expected 1), skipping\n", xref_count);
        return 0;
    }

    int32_t start = xref - SAL_SEARCH_BYTES;
    if (start < 0) start = 0;
    for (int32_t off = xref - 4; off >= start; off -= 4) {
        uint32_t raw = read_instr(buffer, off);
        if (!sal_is_b_cond_instr(raw) && !sal_is_cbz_cbnz_instr(raw))
            continue;

        int32_t target = sal_imm19_branch_target(off, raw);
        if (target < xref - SAL_BLOCK_BYTES || target > xref)
            continue;
        if (!sal_block_falls_through_to(buffer, target, xref))
            continue;

        br = off;
        br_count++;
    }
    if (br_count != 1) {
        printf("set-active lock bypass: gate branch count %d "
               "(expected 1), skipping\n", br_count);
        return 0;
    }

    printf("set-active lock bypass: NOP branch @ 0x%X (0x%08X)\n",
           br, read_instr(buffer, br));
    write_instr(buffer, br, NOP);
    return 1;
}
