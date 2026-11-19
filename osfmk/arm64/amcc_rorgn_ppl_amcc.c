/*
 * Open Mapple: files.arm64 builds this for nos_arm_asm, but the source only ships
 * in Apple's closed per-SoC library. It implements the AMCC read-only region
 * (KTRR/CTRR kernel text lockdown (amcc variant)), which needs Apple memory controller
 * hardware; nothing references it on MT6781 (no KERNEL_INTEGRITY_KTRR/CTRR).
 */
#include <stdint.h>

static const uint8_t mapple_no_amcc_rorgn_amcc __attribute__((unused)) = 0;
