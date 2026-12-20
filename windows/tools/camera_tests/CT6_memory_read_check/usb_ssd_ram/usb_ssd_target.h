/* Per-target verified offsets for ILCE-7CM2 (Ver. 2.01).
 * libInfraMediaCommon.so SHA-256: d7cd602e9348e51703a6d3da396cfda949ea306856df7fa0deb62df1ff4ca974
 * libInfraMediaConfig.so SHA-256: 756aa62554f970b7fbfd609d2a53008a3ecc80c608a98ef778baa399efcbebaf
 */
#pragma once
#include <stdint.h>

#define TARGET_LABEL                   "A7C II 2.01"
#define TARGET_DAEMON_NAME             "c2_usb_ssd_ram"
#define TARGET_LOG_PATH                "/tmp_wbshd/usb_ssd_ram.log"
#define TARGET_LOCK_PATH               "/tmp_wbshd/usb_ssd_ram.lock"
#define TARGET_BIN_PATH                "/tmp_wbshd/c2_usb_ssd_ram"

/* Single-slot body: target Slot 1 (0x1000) ONLY via live InfraMediaConfig match.
 * No blind TARGET_SLOT_FALLBACK — aborts safely if 0x1000 is not found in live MCFG. */
#define TARGET_MEDIA_ID                0x1000u
#define TARGET_SLOT1_ID                0x1000u
#define TARGET_REQUIRE_DISTINCT_SLOT1  0
#define TARGET_SLOT_DESC               "Slot 1"

/* Tally IPC queue not independently verified on A7C II 2.01: disabled. */
#define TARGET_HAS_VERIFIED_TALLY      0

/* libInfraMediaConfig.so */
#define MCFG_SINGLETON_PTR_OFF         0x0001c478ULL /* InfraMediaConfigMcmd::mp_infraIns */

/* libInfraMediaCommon.so */
#define MCMN_DEVINFO_PTR_OFF           0x0007a5a0ULL
#define MCMN_DEVINFO_CNT_OFF           0x0007a58cULL
#define MCMN_FN_SCSI_OPEN_OFF          0x0003ef9cULL
#define MCMN_FN_RM_OPEN_OFF            0x0003c474ULL

/* Byte-verified 5-instruction RAM patch inside mcmn_drv_scsi_open -> "/dev/sda" @ 0x54554 */
#define MCMN_PATCH_ADRP_OFF            0x0003f008ULL
#define MCMN_PATCH_ADRP_ORIG           0xf9403660u
#define MCMN_PATCH_ADRP_NEW            0xb00000b6u /* adrp x22, #0x54000 */

#define MCMN_PATCH_ADD_OFF             0x0003f014ULL
#define MCMN_PATCH_ADD_ORIG            0xf9400016u
#define MCMN_PATCH_ADD_NEW             0x911552d6u /* add x22, x22, #0x554 ("/dev/sda") */

#define MCMN_PATCH_XFER_OFF            0x0003f35cULL
#define MCMN_PATCH_XFER_ORIG           0xd2a00040u
#define MCMN_PATCH_XFER_NEW            0xd2a00200u /* mov x0, #0x100000 (1 MB DMA) */

#define MCMN_PATCH_SPD_OFF             0x0003f364ULL
#define MCMN_PATCH_SPD_ORIG            0x52800061u
#define MCMN_PATCH_SPD_NEW             0x52805a01u /* mov w1, #0x2d0 (V90 720 Mbps) */

#define MCMN_PATCH_TYPE_OFF            0x0003f388ULL
#define MCMN_PATCH_TYPE_ORIG           0x52906000u
#define MCMN_PATCH_TYPE_NEW            0x52904040u /* mov w0, #0x8202 (SDXC) */
