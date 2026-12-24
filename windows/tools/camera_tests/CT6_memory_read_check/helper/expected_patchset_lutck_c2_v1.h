/* Generated for lutck_c2_v1 by build_c2_patchset_helpers.py. Do not edit. */
/* Target library: /appFw.so. OFFLINE-EMULATED ONLY. */
#define DESIGN_NAME "lutck_c2_v1"
#define GUARD_COUNT 4U
#define WRITE_COUNT 5U
struct app_guard { unsigned long addr; unsigned int len; int is_rw; const unsigned char *bytes; };
struct app_write { unsigned long addr; unsigned int len; int is_rw; const unsigned char *old_bytes; const unsigned char *new_bytes; };
static const unsigned char g_0[16] = { 0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char g_1[12] = { 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char g_2[8] = { 0x00, 0x00, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00 };
static const unsigned char g_3[12] = { 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_old_0[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_new_0[4] = { 0x00, 0x00, 0x01, 0x01 };
static const unsigned char w_old_1[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_new_1[4] = { 0x00, 0x00, 0x00, 0x01 };
static const unsigned char w_old_2[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_new_2[4] = { 0x00, 0x00, 0x01, 0x01 };
static const unsigned char w_old_3[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_new_3[4] = { 0x00, 0x00, 0x00, 0x01 };
static const unsigned char w_old_4[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char w_new_4[4] = { 0x01, 0x01, 0x00, 0x00 };
static const struct app_guard app_guards[GUARD_COUNT] = {
    { 0x0UL, 16U, 0, g_0 },
    { 0x3e5dc3cUL, 12U, 0, g_1 },
    { 0x3e5dc50UL, 8U, 0, g_2 },
    { 0x3eadc94UL, 12U, 0, g_3 },
};
static const struct app_write app_writes[WRITE_COUNT] = {
    { 0x3e5dc48UL, 4U, 0, w_old_0, w_new_0 },
    { 0x3e5dc4cUL, 4U, 0, w_old_1, w_new_1 },
    { 0x3eadca0UL, 4U, 0, w_old_2, w_new_2 },
    { 0x3eadca4UL, 4U, 0, w_old_3, w_new_3 },
    { 0x3eadca8UL, 4U, 0, w_old_4, w_new_4 },
};
