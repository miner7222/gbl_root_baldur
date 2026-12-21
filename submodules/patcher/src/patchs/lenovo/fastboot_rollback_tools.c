#include "patchs/lenovo/fastboot_rollback_tools.h"
#include "arm64_inst/utils.h"
#include <string.h>

/* Fastboot rollback tools for AVB ABL builds.
 *
 * Features injected into the in-memory ABL image:
 *   1. `oem clearindex`: zero DeviceInfo.rollback_index[0..31] and persist
 *      DeviceInfo through the same writer used by WriteRollbackIndex.
 *   2. `getvar all`: append `stored_rollback_index:<idx> = <hex>` lines.
 *   3. `getvar all`: append `region:<ROW|PRC>` read from the RPMB DeviceInfo
 *      region record when the firmware provides that record.
 *   4. `getvar region` and `getvar stored_rollback_index`: answer the same
 *      values as individual variables (original TB321/TB520 publish 32
 *      same-named `stored_rollback_index` entries, so only the base name is
 *      valid, not a `:N` suffix).
 *
 * The stock ABL has no such command/getvar entry. The injection reuses the
 * low-impact `oem audio-framework` fastboot command slot, retargets the
 * getvar-all branch through a cave stub, and keeps all writes conditional on
 * locating every required site first.
 */
#define FRT_CAVE_SIZE 0x300u
#define FRT_RET_X30 0xD65F03C0u
#define FRT_DEVINFO_REGION_OFFSET 0xD10u
#define FRT_REGION_CODE_OFFSET 0x48u
#define FRT_REGION_CODE_FIELD (FRT_DEVINFO_REGION_OFFSET + FRT_REGION_CODE_OFFSET)

typedef struct {
    int32_t delta;
    int32_t text_raw_start;
    int32_t text_raw_end;
    int32_t text_va;
    int32_t data_va_start;
    int32_t data_va_end;
} frt_AblPeLayout;

typedef struct {
    int32_t cmd_off;
    int32_t cmd_len;
    int32_t table_off;
    uint64_t handler_va;
} frt_FastbootCmdEntry;

typedef struct {
    int32_t hook_cbz_off;
    int32_t all_target_off;
    int32_t formatter_off;
    int32_t send_info_off;
    int32_t delay_off;
    int32_t cmp_off;
    int32_t fail_bl_off;
    int32_t fail_fn;
    int32_t fail_ret_off;
} frt_FastbootGetvarSites;

static uint32_t frt_read_u32_unaligned(const char* buffer, int32_t off) {
    return (uint8_t)buffer[off]
         | ((uint8_t)buffer[off + 1] << 8)
         | ((uint8_t)buffer[off + 2] << 16)
         | ((uint8_t)buffer[off + 3] << 24);
}

static uint64_t frt_read_u64_unaligned(const char* buffer, int32_t off) {
    uint64_t v = 0;
    for (int32_t i = 0; i < 8; ++i)
        v |= ((uint64_t)(uint8_t)buffer[off + i]) << (i * 8);
    return v;
}

static uint16_t frt_read_u16_unaligned(const char* buffer, int32_t off) {
    return (uint16_t)((uint8_t)buffer[off]
                    | ((uint16_t)(uint8_t)buffer[off + 1] << 8));
}

static void frt_write_u64_unaligned(char* buffer, int32_t off, uint64_t val) {
    for (int32_t i = 0; i < 8; ++i)
        buffer[off + i] = (char)((val >> (i * 8)) & 0xFF);
}

static bool frt_is_standalone_cstr(const char* buffer, int32_t size,
                                   int32_t off, int32_t len) {
    if (off < 0 || off + len >= size) return false;
    if (buffer[off + len] != 0) return false;
    if (off > 0 && buffer[off - 1] != 0) return false;
    return true;
}

static bool frt_is_cbz_x0(uint32_t raw) {
    return (raw & 0xFF00001Fu) == 0xB4000000u;
}

static int32_t frt_find_string_offset(const char* buffer, int32_t size,
                                      const char* needle) {
    int32_t len = (int32_t)strlen(needle);
    if (len == 0 || size < len)
        return -1;
    for (int32_t off = 0; off <= size - len; ++off)
        if (memcmp(buffer + off, needle, len) == 0)
            return off;
    return -1;
}

static int32_t frt_detect_pe_image_delta(const char* buffer, int32_t size) {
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

        uint32_t pe_rel = frt_read_u32_unaligned(buffer, off + 0x3c);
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

static int64_t frt_calc_adrl_file_offset(const char* buffer, int32_t size,
                                         int32_t adrp_off,
                                         uint64_t load_base) {
    DecodedInst d0 = decode_at(buffer, adrp_off);
    DecodedInst d1 = decode_at(buffer, adrp_off + 4);

    if (d0.type != INST_ADRP) return -1;
    if (d1.type != INST_ADD_X_IMM) return -1;
    if (d1.rt != d0.rt || d1.rn != d0.rt) return -1;

    int32_t image_delta = frt_detect_pe_image_delta(buffer, size);
    int64_t image_off = (int64_t)adrp_off - image_delta;
    if (image_off < 0) return -1;

    uint64_t pc      = load_base + (uint64_t)image_off;
    uint64_t page_pc = pc & ~0xFFFull;
    uint64_t target_va = (uint64_t)((int64_t)page_pc + d0.simm) + d1.imm;
    return (int64_t)(target_va - load_base) + image_delta;
}

static bool frt_is_sub_sp_sp_imm(uint32_t raw) {
    return (raw & 0xFFC003FFu) == 0xD10003FFu;
}

static int32_t frt_find_rollback_index_start(const char* buffer, int32_t size,
                                             const char* msg) {
    int32_t msg_off = frt_find_string_offset(buffer, size, msg);
    int32_t found = -1;
    int32_t count = 0;

    if (msg_off < 0)
        return -1;

    for (int32_t xref = 0; xref <= size - 8; xref += 4) {
        if (frt_calc_adrl_file_offset(buffer, size, xref, 0) != msg_off)
            continue;

        int32_t start = xref - 0xA0;
        if (start < 0) start = 0;
        for (int32_t off = xref; off >= start; off -= 4) {
            if (read_instr(buffer, off) != 0xD503233Fu)
                continue;
            if (!frt_is_sub_sp_sp_imm(read_instr(buffer, off + 4)))
                continue;
            found = off;
            count++;
            break;
        }
    }

    return count == 1 ? found : -1;
}

static int32_t frt_find_write_rollback_index_start(const char* buffer,
                                                   int32_t size) {
    static const char msg[] =
        "WriteRollbackIndex Location %d, RollbackIndex %d";
    return frt_find_rollback_index_start(buffer, size, msg);
}

static int32_t frt_pe_file_to_va(const frt_AblPeLayout* l, int32_t off) {
    return l->text_va + (off - l->text_raw_start);
}

static int32_t frt_pe_va_to_file(const frt_AblPeLayout* l, uint64_t va) {
    if (va < (uint64_t)l->text_va)
        return -1;
    uint64_t rel = va - (uint64_t)l->text_va;
    uint64_t file_off = (uint64_t)l->text_raw_start + rel;
    if (file_off >= (uint64_t)l->text_raw_end)
        return -1;
    return (int32_t)file_off;
}

static bool frt_parse_abl_pe_layout(const char* buffer, int32_t size,
                                    frt_AblPeLayout* out) {
    bool have_text = false;
    bool have_data = false;
    memset(out, 0, sizeof(*out));

    int32_t delta = frt_detect_pe_image_delta(buffer, size);
    out->delta = delta;
    if (delta < 0 || delta + 0x40 > size)
        return false;

    uint32_t pe_rel = frt_read_u32_unaligned(buffer, delta + 0x3c);
    int64_t pe64 = (int64_t)delta + (int64_t)pe_rel;
    if (pe64 < 0 || pe64 + 24 > size)
        return false;
    int32_t pe = (int32_t)pe64;
    if (frt_read_u32_unaligned(buffer, pe) != 0x00004550u)
        return false;

    uint16_t nsec = frt_read_u16_unaligned(buffer, pe + 6);
    uint16_t opt_size = frt_read_u16_unaligned(buffer, pe + 20);
    int64_t sec64 = (int64_t)pe + 24 + (int64_t)opt_size;
    if (sec64 < 0 || sec64 + (int64_t)nsec * 40 > size)
        return false;
    int32_t sec = (int32_t)sec64;

    for (uint16_t i = 0; i < nsec; ++i) {
        int32_t sh = sec + (int32_t)i * 40;
        uint32_t vsize = frt_read_u32_unaligned(buffer, sh + 8);
        uint32_t va = frt_read_u32_unaligned(buffer, sh + 12);
        uint32_t raw_size = frt_read_u32_unaligned(buffer, sh + 16);
        uint32_t raw_ptr = frt_read_u32_unaligned(buffer, sh + 20);
        uint32_t chars = frt_read_u32_unaligned(buffer, sh + 36);

        if (!have_text && (chars & 0x20000000u) && raw_size > 0) {
            int64_t rs = (int64_t)delta + (int64_t)raw_ptr;
            int64_t re = rs + (int64_t)raw_size;
            if (rs < 0 || re > size)
                return false;
            out->text_raw_start = (int32_t)rs;
            out->text_raw_end = (int32_t)re;
            out->text_va = (int32_t)va;
            have_text = true;
        }

        if (!have_data && buffer[sh] == '.' && buffer[sh + 1] == 'd'
            && buffer[sh + 2] == 'a' && buffer[sh + 3] == 't'
            && buffer[sh + 4] == 'a') {
            if (vsize < raw_size) vsize = raw_size;
            out->data_va_start = (int32_t)va;
            out->data_va_end = (int32_t)(va + vsize);
            have_data = true;
        }
    }

    return have_text && have_data && out->text_raw_end > out->text_raw_start;
}

static int32_t frt_find_executable_cave(const frt_AblPeLayout* l,
                                        const char* buffer, int32_t needed) {
    int32_t p = l->text_raw_end;
    while (p > l->text_raw_start && buffer[p - 1] == 0)
        --p;
    int32_t cave = (p + 15) & ~15;
    if (cave < l->text_raw_start)
        cave = l->text_raw_start;
    if (cave + needed > l->text_raw_end)
        return -1;
    for (int32_t i = 0; i < needed; ++i)
        if (buffer[cave + i] != 0)
            return -1;
    return cave;
}

static int32_t frt_find_unique_standalone_cstr(const char* buffer,
                                               int32_t size,
                                               const char* needle) {
    int32_t len = (int32_t)strlen(needle);
    int32_t found = -1;
    int32_t count = 0;

    if (len <= 0 || size < len + 1)
        return -1;
    for (int32_t off = 0; off + len < size; ++off) {
        if (memcmp(buffer + off, needle, len) != 0)
            continue;
        if (!frt_is_standalone_cstr(buffer, size, off, len))
            continue;
        found = off;
        count++;
    }
    return count == 1 ? found : -1;
}

static int32_t frt_find_unique_adrp_add_xref(const char* buffer, int32_t size,
                                             int32_t target_file_off) {
    int32_t found = -1;
    int32_t count = 0;

    if (target_file_off < 0)
        return -1;
    for (int32_t off = 0; off + 8 <= size; off += 4) {
        if (decode_at(buffer, off).type != INST_ADRP)
            continue;
        if (frt_calc_adrl_file_offset(buffer, size, off, 0) != target_file_off)
            continue;
        found = off;
        count++;
    }
    return count == 1 ? found : -1;
}

static bool frt_is_bl_instr(uint32_t raw) {
    return (raw & 0xFC000000u) == 0x94000000u;
}

static int32_t frt_bl_target_file_off(int32_t bl_off, uint32_t raw) {
    int32_t imm26 = (int32_t)(raw & 0x03FFFFFFu);
    if (imm26 & 0x02000000)
        imm26 |= ~0x03FFFFFF;
    return bl_off + (imm26 << 2);
}

static int32_t frt_cbz_target_file_off(int32_t cbz_off, uint32_t raw) {
    int32_t imm19 = (int32_t)((raw >> 5) & 0x7FFFFu);
    if (imm19 & 0x40000)
        imm19 |= ~0x7FFFF;
    return cbz_off + (imm19 << 2);
}

static int32_t frt_find_fastboot_response_sender(const char* buffer,
                                                 int32_t size,
                                                 const char* status) {
    int32_t str_off = frt_find_unique_standalone_cstr(buffer, size, status);
    if (str_off < 0)
        return -1;
    int32_t xref = frt_find_unique_adrp_add_xref(buffer, size, str_off);
    if (xref < 0)
        return -1;
    for (int32_t a = xref - 4; a >= xref - 0x80 && a >= 0; a -= 4) {
        if (read_instr(buffer, a) == 0xD503233Fu)
            return a;
    }
    return -1;
}

static bool frt_find_fastboot_cmd_entry(const char* buffer, int32_t size,
                                        const frt_AblPeLayout* layout,
                                        const char* cmd,
                                        frt_FastbootCmdEntry* out) {
    int32_t cmd_off = frt_find_unique_standalone_cstr(buffer, size, cmd);
    if (cmd_off < 0)
        return false;
    int32_t cmd_va = frt_pe_file_to_va(layout, cmd_off);
    int32_t found = -1;
    int32_t count = 0;
    uint64_t handler_va = 0;

    for (int32_t ent = 0; ent + 16 <= size; ent += 8) {
        if (frt_read_u64_unaligned(buffer, ent) != (uint64_t)cmd_va)
            continue;
        uint64_t h = frt_read_u64_unaligned(buffer, ent + 8);
        if ((h & 3u) || frt_pe_va_to_file(layout, h) < 0)
            continue;
        found = ent;
        handler_va = h;
        count++;
    }
    if (count != 1)
        return false;

    out->cmd_off = cmd_off;
    out->cmd_len = (int32_t)strlen(cmd);
    out->table_off = found;
    out->handler_va = handler_va;
    return true;
}

static bool frt_find_getvar_sites(const char* buffer, int32_t size,
                                  const frt_AblPeLayout* layout,
                                  frt_FastbootGetvarSites* out) {
    memset(out, 0, sizeof(*out));
    out->delay_off = -1;

    frt_FastbootCmdEntry getvar;
    if (!frt_find_fastboot_cmd_entry(buffer, size, layout, "getvar:",
                                     &getvar))
        return false;
    int32_t handler = frt_pe_va_to_file(layout, getvar.handler_va);
    if (handler < 0)
        return false;

    int32_t all_off = frt_find_unique_standalone_cstr(buffer, size, "all");
    if (all_off < 0)
        return false;
    int32_t xref = frt_find_unique_adrp_add_xref(buffer, size, all_off);
    if (xref < handler || xref >= handler + 0x500)
        return false;

    int32_t cbz_off = -1;
    int32_t all_target = -1;
    int32_t cmp_target = -1;
    for (int32_t off = xref + 4; off + 8 <= xref + 0x30; off += 4) {
        uint32_t raw = read_instr(buffer, off);
        uint32_t next = read_instr(buffer, off + 4);
        if (!frt_is_bl_instr(raw) || !frt_is_cbz_x0(next))
            continue;
        cbz_off = off + 4;
        cmp_target = frt_bl_target_file_off(off, raw);
        all_target = frt_cbz_target_file_off(cbz_off, next);
        break;
    }
    if (cbz_off < 0 || all_target <= cbz_off
        || all_target < handler || all_target >= handler + 0x600)
        return false;

    int32_t formatter = -1;
    for (int32_t off = handler; off + 4 <= handler + 0x120; off += 4) {
        uint32_t raw = read_instr(buffer, off);
        if (!frt_is_bl_instr(raw))
            continue;
        int32_t tgt = frt_bl_target_file_off(off, raw);
        if (tgt < layout->text_raw_start || tgt >= layout->text_raw_end)
            continue;
        if (tgt + 12 > size)
            continue;
        if (read_instr(buffer, tgt) == 0xD503233Fu
            && read_instr(buffer, tgt + 4) == 0xD10403FFu
            && read_instr(buffer, tgt + 8) == 0xF9007BFEu) {
            formatter = tgt;
            break;
        }
    }
    if (formatter < 0)
        return false;

    int32_t send_info = frt_find_fastboot_response_sender(buffer, size,
                                                          "INFO");
    if (send_info < 0)
        return false;
    int32_t delay = -1;
    for (int32_t off = all_target; off + 8 <= all_target + 0x200; off += 4) {
        uint32_t raw = read_instr(buffer, off);
        if (!frt_is_bl_instr(raw)
            || frt_bl_target_file_off(off, raw) != send_info)
            continue;
        uint32_t next = read_instr(buffer, off + 4);
        if (frt_is_bl_instr(next))
            delay = frt_bl_target_file_off(off + 4, next);
        break;
    }

    out->hook_cbz_off = cbz_off;
    out->all_target_off = all_target;
    out->formatter_off = formatter;
    out->send_info_off = send_info;
    out->delay_off = delay;
    out->cmp_off = cmp_target;
    int32_t fail_bl = -1;
    int32_t fail_fn = -1;
    int32_t fail_ret = -1;
    int32_t fail_str = frt_find_unique_standalone_cstr(
        buffer, size, "GetVar Variable Not found");
    int32_t fail_xref = fail_str >= 0
        ? frt_find_unique_adrp_add_xref(buffer, size, fail_str) : -1;
    if (fail_xref >= handler && fail_xref < handler + 0x900) {
        for (int32_t off = fail_xref + 8; off + 4 <= fail_xref + 0x14;
             off += 4) {
            uint32_t raw = read_instr(buffer, off);
            if (!frt_is_bl_instr(raw))
                continue;
            int32_t tgt = frt_bl_target_file_off(off, raw);
            if (tgt < layout->text_raw_start
                || tgt >= layout->text_raw_end)
                break;
            fail_bl = off;
            fail_fn = tgt;
            fail_ret = off + 4;
            break;
        }
    }
    out->fail_bl_off = fail_bl;
    out->fail_fn = fail_fn;
    out->fail_ret_off = fail_ret;
    return true;
}

static bool frt_find_rollback_deviceinfo_storage(
    const char* buffer, int32_t size, const frt_AblPeLayout* layout,
    uint64_t* base_va, int32_t* persist_fn) {
    int32_t write_fn = frt_find_write_rollback_index_start(buffer, size);
    if (write_fn < 0)
        return false;

    int32_t store_off = -1;
    int32_t limit = write_fn + 0x120;
    if (limit > size - 4) limit = size - 4;
    for (int32_t off = write_fn; off <= limit; off += 4) {
        DecodedInst d = decode_at(buffer, off);
        if (d.type == INST_STR_X_IMM && d.imm == 0x898) {
            store_off = off;
            break;
        }
    }
    if (store_off < 0)
        return false;

    int32_t persist = -1;
    for (int32_t off = store_off + 4; off + 4 <= store_off + 0x30; off += 4) {
        uint32_t raw = read_instr(buffer, off);
        if (!frt_is_bl_instr(raw))
            continue;
        persist = frt_bl_target_file_off(off, raw);
        break;
    }
    if (persist < 0 || persist < layout->text_raw_start
        || persist >= layout->text_raw_end)
        return false;

    uint64_t base = 0;
    bool found = false;

    for (int32_t off = write_fn; off < store_off; off += 4) {
        if (decode_at(buffer, off).type != INST_ADRP)
            continue;
        int64_t target_off = frt_calc_adrl_file_offset(buffer, size, off, 0);
        if (target_off < 0)
            continue;
        int64_t va = target_off - layout->delta;
        if (va >= layout->data_va_start && va < layout->data_va_end) {
            base = (uint64_t)va;
            found = true;
        }
    }

    if (!found) {
        for (int32_t off = store_off - 4; off >= write_fn; off -= 4) {
            uint32_t raw = read_instr(buffer, off);
            if (!frt_is_bl_instr(raw))
                continue;
            int32_t h = frt_bl_target_file_off(off, raw);
            if (h < layout->text_raw_start || h >= layout->text_raw_end)
                continue;

            bool h_mov1 = false;
            bool h_ret = false;
            uint64_t h_base = 0;
            bool h_base_found = false;
            for (int32_t j = 0; j < 8; ++j) {
                int32_t o = h + j * 4;
                if (o + 4 > layout->text_raw_end)
                    break;
                uint32_t ins = read_instr(buffer, o);
                if (decode_at(buffer, o).type == INST_ADRP) {
                    int64_t target_off = frt_calc_adrl_file_offset(
                        buffer, size, o, 0);
                    if (target_off >= 0) {
                        int64_t va = target_off - layout->delta;
                        if (va >= layout->data_va_start
                            && va < layout->data_va_end) {
                            h_base = (uint64_t)va;
                            h_base_found = true;
                        }
                    }
                }
                if (ins == 0x52800020u) h_mov1 = true;
                if (ins == FRT_RET_X30) { h_ret = true; break; }
            }
            if (h_base_found && h_mov1 && h_ret) {
                base = h_base;
                found = true;
                break;
            }
        }
    }

    if (!found)
        return false;

    *base_va = base;
    *persist_fn = persist;
    return true;
}

static uint32_t frt_enc_bl_file(int32_t from, int32_t to) {
    int32_t imm26 = (to - from) >> 2;
    return 0x94000000u | ((uint32_t)imm26 & 0x03FFFFFFu);
}

static uint32_t frt_enc_b_file(int32_t from, int32_t to) {
    int32_t imm26 = (to - from) >> 2;
    return 0x14000000u | ((uint32_t)imm26 & 0x03FFFFFFu);
}

static uint32_t frt_enc_b_cond_file(int32_t from, int32_t to, uint8_t cond) {
    int32_t imm19 = (to - from) >> 2;
    return 0x54000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | cond;
}

static uint32_t frt_enc_cbz_x_file(int32_t from, int32_t to) {
    int32_t imm19 = (to - from) >> 2;
    return 0xB4000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5);
}

static uint32_t frt_enc_cbnz_w_file(int32_t from, int32_t to, uint8_t rt) {
    int32_t imm19 = (to - from) >> 2;
    return 0x35000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | rt;
}

static uint32_t frt_enc_adr_file(uint8_t rd, int32_t from, int32_t to) {
    uint32_t imm21 = (uint32_t)(to - from);
    uint32_t immlo = imm21 & 3u;
    uint32_t immhi = (imm21 >> 2) & 0x7FFFFu;
    return 0x10000000u | (immlo << 29) | (immhi << 5) | rd;
}

static uint32_t frt_enc_sub_sp_sp(uint32_t imm) {
    return 0xD1000000u | ((imm & 0xFFFu) << 10) | (31u << 5) | 31u;
}

static uint32_t frt_enc_add_sp_sp(uint32_t imm) {
    return 0x91000000u | ((imm & 0xFFFu) << 10) | (31u << 5) | 31u;
}

static uint32_t frt_enc_add_x_imm(uint8_t rd, uint8_t rn, uint32_t imm) {
    return 0x91000000u | ((imm & 0xFFFu) << 10) | ((uint32_t)rn << 5) | rd;
}

static uint32_t frt_enc_add_w_imm(uint8_t rd, uint8_t rn, uint32_t imm) {
    return 0x11000000u | ((imm & 0xFFFu) << 10) | ((uint32_t)rn << 5) | rd;
}

static uint32_t frt_enc_stp_x_unsigned(uint8_t rn, uint8_t rt1, uint8_t rt2,
                                       uint32_t imm) {
    return 0xA9000000u | (((imm >> 3) & 0x7Fu) << 15)
         | ((uint32_t)rt2 << 10) | ((uint32_t)rn << 5) | rt1;
}

static uint32_t frt_enc_ldp_x_unsigned(uint8_t rn, uint8_t rt1, uint8_t rt2,
                                       uint32_t imm) {
    return 0xA9400000u | (((imm >> 3) & 0x7Fu) << 15)
         | ((uint32_t)rt2 << 10) | ((uint32_t)rn << 5) | rt1;
}

static uint32_t frt_enc_str_x_unsigned(uint8_t rn, uint8_t rt, uint32_t imm) {
    return 0xF9000000u | (((imm >> 3) & 0xFFFu) << 10)
         | ((uint32_t)rn << 5) | rt;
}

static uint32_t frt_enc_ldr_x_unsigned(uint8_t rn, uint8_t rt, uint32_t imm) {
    return 0xF9400000u | (((imm >> 3) & 0xFFFu) << 10)
         | ((uint32_t)rn << 5) | rt;
}

static uint32_t frt_enc_mov_x(uint8_t rd, uint8_t rm) {
    return 0xAA0003E0u | ((uint32_t)rm << 16) | rd;
}

static uint32_t frt_enc_mov_w(uint8_t rd, uint8_t rm) {
    return 0x2A0003E0u | ((uint32_t)rm << 16) | rd;
}

static uint32_t frt_enc_movz_w(uint8_t rd, uint16_t imm16) {
    return 0x52800000u | ((uint32_t)imm16 << 5) | rd;
}

static uint32_t frt_enc_cmp_w_reg(uint8_t rn, uint8_t rm) {
    return 0x6B000000u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | 31u;
}

static int32_t frt_emit_u32_instr(char* buffer, int32_t off, uint32_t raw) {
    write_instr(buffer, off, raw);
    return off + 4;
}

static uint32_t frt_enc_adrp_rva(uint8_t rd, int32_t pc_rva,
                                 int32_t target_rva) {
    int32_t page_delta = ((target_rva & ~0xFFF) - (pc_rva & ~0xFFF)) >> 12;
    uint32_t imm21 = (uint32_t)page_delta & 0x1FFFFFu;
    return 0x90000000u | ((imm21 & 3u) << 29)
         | (((imm21 >> 2) & 0x7FFFFu) << 5) | rd;
}

static int32_t frt_emit_adrp_add_addr(char* buffer, int32_t off, uint8_t rd,
                                      int32_t pc_rva, int32_t target_rva) {
    uint32_t add = 0x91000000u
                 | (((uint32_t)target_rva & 0xFFFu) << 10)
                 | ((uint32_t)rd << 5) | rd;
    off = frt_emit_u32_instr(buffer, off,
                             frt_enc_adrp_rva(rd, pc_rva, target_rva));
    return frt_emit_u32_instr(buffer, off, add);
}

int32_t patch_fastboot_rollback_tools(char* buffer, int32_t size) {
    frt_AblPeLayout layout;
    frt_FastbootCmdEntry audio_cmd;
    frt_FastbootCmdEntry getvar_cmd;
    frt_FastbootGetvarSites gv;
    uint64_t devinfo_base = 0;
    int32_t persist_fn = -1;

    if (!frt_parse_abl_pe_layout(buffer, size, &layout))
        return 0;
    if (!frt_find_fastboot_cmd_entry(buffer, size, &layout,
                                     "oem audio-framework", &audio_cmd))
        return 0;
    if (!frt_find_fastboot_cmd_entry(buffer, size, &layout, "getvar:",
                                     &getvar_cmd))
        return 0;
    (void)getvar_cmd;
    if (!frt_find_getvar_sites(buffer, size, &layout, &gv))
        return 0;
    if (!frt_find_rollback_deviceinfo_storage(buffer, size, &layout,
                                              &devinfo_base, &persist_fn))
        return 0;

    bool has_region =
        frt_find_unique_standalone_cstr(buffer, size, "deadbeef") >= 0
        && frt_find_unique_standalone_cstr(buffer, size, "beefdead") >= 0;

    int32_t send_okay = frt_find_fastboot_response_sender(buffer, size,
                                                          "OKAY");
    int32_t send_fail = frt_find_fastboot_response_sender(buffer, size,
                                                          "FAIL");
    if (send_okay < 0 || send_fail < 0)
        return 0;

    int32_t cave_off = frt_find_executable_cave(&layout, buffer,
                                                (int32_t)FRT_CAVE_SIZE);
    if (cave_off < 0)
        return 0;

    static const char new_cmd[] = "oem clearindex";
    static const char fail_msg[] = "clearindex failed";
    static const char gv_fmt[] = "stored_rollback_index:%d = %x";
    if ((int32_t)(sizeof(new_cmd) - 1) > audio_cmd.cmd_len)
        return 0;

    int32_t clear_start = cave_off;
    int32_t pos = clear_start;
    pos = frt_emit_u32_instr(buffer, pos, 0xD503245Fu); /* BTI C */
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_sub_sp_sp(0x40));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_stp_x_unsigned(31, 19, 20, 0x10));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_stp_x_unsigned(31, 21, 30, 0x20));
    pos = frt_emit_adrp_add_addr(buffer, pos, 19, pos - layout.delta,
                                 (int32_t)devinfo_base);
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(20, 19, 0x898));
    for (int32_t i = 0; i < 16; ++i)
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_stp_x_unsigned(20, 31, 31,
                                                        (uint32_t)(i * 16)));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(0, 1));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(1, 19));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_bl_file(pos, persist_fn));
    int32_t cbnz_fail_pos = pos;
    pos += 4;
    int32_t adr_ok_pos = pos;
    pos += 4;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_bl_file(pos, send_okay));
    int32_t b_done_pos = pos;
    pos += 4;
    int32_t fail_label = pos;
    int32_t adr_fail_pos = pos;
    pos += 4;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_bl_file(pos, send_fail));
    int32_t done_label = pos;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldp_x_unsigned(31, 21, 30, 0x20));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldp_x_unsigned(31, 19, 20, 0x10));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_sp_sp(0x40));
    pos = frt_emit_u32_instr(buffer, pos, FRT_RET_X30);

    pos = (pos + 3) & ~3;
    int32_t empty_str_off = pos;
    buffer[pos++] = 0;
    int32_t fail_str_off = pos;
    for (int32_t i = 0; i < (int32_t)sizeof(fail_msg); ++i)
        buffer[pos++] = fail_msg[i];
    pos = (pos + 3) & ~3;

    write_instr(buffer, cbnz_fail_pos,
                frt_enc_cbnz_w_file(cbnz_fail_pos, fail_label, 0));
    write_instr(buffer, adr_ok_pos,
                frt_enc_adr_file(0, adr_ok_pos, empty_str_off));
    write_instr(buffer, b_done_pos, frt_enc_b_file(b_done_pos, done_label));
    write_instr(buffer, adr_fail_pos,
                frt_enc_adr_file(0, adr_fail_pos, fail_str_off));

    int32_t getvar_stub = pos;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_sub_sp_sp(0x100));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_stp_x_unsigned(31, 19, 20, 0x80));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_stp_x_unsigned(31, 21, 22, 0x90));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_str_x_unsigned(31, 23, 0xa0));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_str_x_unsigned(31, 30, 0xa8));
    pos = frt_emit_adrp_add_addr(buffer, pos, 19, pos - layout.delta,
                                 (int32_t)devinfo_base);
    if (has_region) {
        /* Refresh the DeviceInfo snapshot so a region change made in this
         * fastboot session is visible without a reboot. */
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(0, 0));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(1, 19));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, persist_fn));
    }
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(20, 0));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(21, 0x20));
    int32_t adr_fmt_pos = pos;
    pos += 4;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(23, 19, 0x898));
    int32_t loop_label = pos;
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldr_x_unsigned(23, 4, 0));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(0, 31, 0));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(1, 0x80));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(2, 22));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_w(3, 20));
    pos = frt_emit_u32_instr(buffer, pos,
                             frt_enc_bl_file(pos, gv.formatter_off));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(0, 31, 0));
    pos = frt_emit_u32_instr(buffer, pos,
                             frt_enc_bl_file(pos, gv.send_info_off));
    if (gv.delay_off >= 0)
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, gv.delay_off));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_w_imm(20, 20, 1));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(23, 23, 8));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_cmp_w_reg(20, 21));
    pos = frt_emit_u32_instr(buffer, pos,
                             frt_enc_b_cond_file(pos, loop_label, 0xBu));
    int32_t adr_region_pos = -1;
    if (has_region) {
        adr_region_pos = pos;
        pos += 4;
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_ldr_x_unsigned(0, 1, 0));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_str_x_unsigned(31, 1, 0x00));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(2, 31, 7));
        pos = frt_emit_u32_instr(
            buffer, pos,
            frt_enc_ldr_x_unsigned(19, 1, FRT_REGION_CODE_FIELD));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_str_x_unsigned(2, 1, 0));
        pos = frt_emit_u32_instr(
            buffer, pos,
            frt_enc_ldr_x_unsigned(19, 1, FRT_REGION_CODE_FIELD + 8u));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_str_x_unsigned(2, 1, 0x08));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_str_x_unsigned(2, 31, 0x10));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(0, 31, 0));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, gv.send_info_off));
        if (gv.delay_off >= 0)
            pos = frt_emit_u32_instr(buffer, pos,
                                     frt_enc_bl_file(pos, gv.delay_off));
    }
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldr_x_unsigned(31, 30, 0xa8));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldr_x_unsigned(31, 23, 0xa0));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldp_x_unsigned(31, 21, 22, 0x90));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_ldp_x_unsigned(31, 19, 20, 0x80));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_sp_sp(0x100));
    pos = frt_emit_u32_instr(buffer, pos, frt_enc_b_file(pos, gv.all_target_off));

    bool individual = gv.cmp_off >= 0 && gv.fail_bl_off >= 0
        && gv.fail_fn >= 0 && gv.fail_ret_off >= 0;
    int32_t one_stub = -1;
    int32_t one_adr_region = -1;
    int32_t one_adr_rb = -1;
    int32_t one_adr_fmt = -1;
    if (individual) {
        one_stub = pos;
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(20, 0));
        int32_t cbnz_after_region = -1;
        int32_t b_done_region = -1;
        if (has_region) {
            pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(0, 19));
            one_adr_region = pos;
            pos += 4;
            pos = frt_emit_u32_instr(buffer, pos,
                                     frt_enc_bl_file(pos, gv.cmp_off));
            cbnz_after_region = pos;
            pos += 4;
            pos = frt_emit_adrp_add_addr(buffer, pos, 21,
                                         pos - layout.delta,
                                         (int32_t)devinfo_base);
            pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(0, 0));
            pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(1, 21));
            pos = frt_emit_u32_instr(buffer, pos,
                                     frt_enc_bl_file(pos, persist_fn));
            pos = frt_emit_u32_instr(
                buffer, pos,
                frt_enc_add_x_imm(0, 21, FRT_REGION_CODE_FIELD));
            pos = frt_emit_u32_instr(buffer, pos,
                                     frt_enc_bl_file(pos, send_okay));
            b_done_region = pos;
            pos += 4;
        }
        int32_t try_rb = pos;
        if (cbnz_after_region >= 0) {
            write_instr(buffer, cbnz_after_region,
                        frt_enc_cbnz_w_file(cbnz_after_region, try_rb, 0));
        }
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(0, 19));
        one_adr_rb = pos;
        pos += 4;
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, gv.cmp_off));
        int32_t cbnz_not_ours = pos;
        pos += 4;

        pos = frt_emit_adrp_add_addr(buffer, pos, 21, pos - layout.delta,
                                     (int32_t)devinfo_base);
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(0, 0));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(1, 21));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, persist_fn));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_sub_sp_sp(0x100));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(0, 31, 0));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(1, 0x80));
        one_adr_fmt = pos;
        pos += 4;
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_movz_w(3, 31));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_ldr_x_unsigned(21, 4, 0x990u));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, gv.formatter_off));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_x_imm(0, 31, 0));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, send_okay));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_add_sp_sp(0x100));
        int32_t b_done_rb = pos;
        pos += 4;
        int32_t not_ours = pos;
        write_instr(buffer, cbnz_not_ours,
                    frt_enc_cbnz_w_file(cbnz_not_ours, not_ours, 0));
        pos = frt_emit_u32_instr(buffer, pos, frt_enc_mov_x(0, 20));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_bl_file(pos, gv.fail_fn));
        int32_t one_done = pos;
        if (b_done_region >= 0) {
            write_instr(buffer, b_done_region,
                        frt_enc_b_file(b_done_region, one_done));
        }
        write_instr(buffer, b_done_rb,
                    frt_enc_b_file(b_done_rb, one_done));
        pos = frt_emit_u32_instr(buffer, pos,
                                 frt_enc_b_file(pos, gv.fail_ret_off));
    }

    pos = (pos + 3) & ~3;
    int32_t fmt_str_off = pos;
    for (int32_t i = 0; i < (int32_t)sizeof(gv_fmt); ++i)
        buffer[pos++] = gv_fmt[i];
    int32_t region_str_off = -1;
    if (has_region) {
        static const char region_fmt[] = "region:";
        pos = (pos + 3) & ~3;
        region_str_off = pos;
        for (int32_t i = 0; i < (int32_t)sizeof(region_fmt); ++i)
            buffer[pos++] = region_fmt[i];
    }
    int32_t region_lit_off = -1;
    int32_t stored_lit_off = -1;
    int32_t rb_fmt_off = -1;
    if (individual) {
        static const char region_lit[] = "region";
        static const char stored_lit[] = "stored_rollback_index";
        static const char rb_fmt[] = "%d = %x";
        pos = (pos + 3) & ~3;
        region_lit_off = pos;
        for (int32_t i = 0; i < (int32_t)sizeof(region_lit); ++i)
            buffer[pos++] = region_lit[i];
        pos = (pos + 3) & ~3;
        stored_lit_off = pos;
        for (int32_t i = 0; i < (int32_t)sizeof(stored_lit); ++i)
            buffer[pos++] = stored_lit[i];
        pos = (pos + 3) & ~3;
        rb_fmt_off = pos;
        for (int32_t i = 0; i < (int32_t)sizeof(rb_fmt); ++i)
            buffer[pos++] = rb_fmt[i];
    }
    if (pos > cave_off + (int32_t)FRT_CAVE_SIZE)
        return 0;

    write_instr(buffer, adr_fmt_pos,
                frt_enc_adr_file(22, adr_fmt_pos, fmt_str_off));
    if (has_region) {
        write_instr(buffer, adr_region_pos,
                    frt_enc_adr_file(0, adr_region_pos, region_str_off));
    }
    if (individual) {
        if (has_region && one_adr_region >= 0) {
            write_instr(buffer, one_adr_region,
                        frt_enc_adr_file(1, one_adr_region, region_lit_off));
        }
        write_instr(buffer, one_adr_rb,
                    frt_enc_adr_file(1, one_adr_rb, stored_lit_off));
        write_instr(buffer, one_adr_fmt,
                    frt_enc_adr_file(2, one_adr_fmt, rb_fmt_off));
        write_instr(buffer, gv.fail_bl_off,
                    frt_enc_b_file(gv.fail_bl_off, one_stub));
    }

    for (int32_t i = 0; i <= audio_cmd.cmd_len; ++i)
        buffer[audio_cmd.cmd_off + i] = 0;
    memcpy(buffer + audio_cmd.cmd_off, new_cmd, sizeof(new_cmd) - 1);

    uint64_t cave_va = (uint64_t)frt_pe_file_to_va(&layout, clear_start);
    frt_write_u64_unaligned(buffer, audio_cmd.table_off + 8, cave_va);
    write_instr(buffer, gv.hook_cbz_off,
                frt_enc_cbz_x_file(gv.hook_cbz_off, getvar_stub));

    printf("fastboot rollback tools: clearindex @ 0x%X "
           "(handler 0x%X -> 0x%X, persist 0x%X, DeviceInfo 0x%X)\n",
           audio_cmd.cmd_off, (uint32_t)audio_cmd.handler_va,
           (uint32_t)cave_va, (uint32_t)persist_fn,
           (uint32_t)devinfo_base);
    printf("fastboot rollback tools: getvar all hook @ 0x%X -> "
           "0x%X, formatter 0x%X, info 0x%X\n",
           gv.hook_cbz_off, getvar_stub, gv.formatter_off,
           gv.send_info_off);
    if (has_region)
        printf("fastboot rollback tools: region field @ DeviceInfo+0x%X\n",
               FRT_REGION_CODE_FIELD);
    if (individual)
        printf("fastboot rollback tools: getvar one hook @ 0x%X -> 0x%X "
               "(cmp 0x%X, fail 0x%X)\n",
               gv.fail_bl_off, one_stub, gv.cmp_off, gv.fail_fn);
    return 2;
}
