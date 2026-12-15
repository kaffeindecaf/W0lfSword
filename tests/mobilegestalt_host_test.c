#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "mobilegestalt/mg_catalog.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what) {
    g_checks++;
    if (ok) {
        printf("  ok   %s\n", what);
    } else {
        g_failures++;
        printf("  FAIL %s\n", what);
    }
}

static int contains(const char *haystack, const char *needle) {
    return haystack && needle && strstr(haystack, needle) != NULL;
}

static int entry_has_flag(const mg_catalog_entry *e, unsigned flag) {
    return e && (e->flags & flag) != 0;
}

int main(void) {
    printf("mobilegestalt host test\n\n");

    printf("catalog consistency\n");
    int catalog_ok = 1;
    for (size_t i = 0; i < mg_catalog_count; i++) {
        const mg_catalog_entry *e = &mg_catalog_table[i];
        if (!e->name || !*e->name || !e->key || !*e->key || !e->desc || !*e->desc) catalog_ok = 0;
        if (!mg_catalog_is_valid_key(e->key)) catalog_ok = 0;
        if (e->type != MG_TYPE_INT && e->type != MG_TYPE_STRING && e->type != MG_TYPE_BOOL &&
            e->type != MG_TYPE_DATA && e->type != MG_TYPE_ARRAY) catalog_ok = 0;
        if ((e->flags & MG_FLAG_NESTED_ARTWORK) && (!e->subkey || !*e->subkey)) catalog_ok = 0;
        if (!(e->flags & MG_FLAG_NESTED_ARTWORK) && e->subkey != NULL) catalog_ok = 0;
        for (size_t j = 0; j < i; j++) {
            const mg_catalog_entry *p = &mg_catalog_table[j];
            if (strcasecmp(e->name, p->name) == 0) catalog_ok = 0;
            if (strcmp(e->key, p->key) == 0) {
                int same_sub = (e->subkey == NULL && p->subkey == NULL) ||
                               (e->subkey && p->subkey && strcmp(e->subkey, p->subkey) == 0);
                if (same_sub) catalog_ok = 0;
            }
        }
    }
    check(catalog_ok, "all catalog entries have valid unique names, keys, types, flags, subkeys");
    check(mg_catalog_count >= 30, "catalog includes the reference-survey additions");

    const mg_catalog_entry *e = NULL;
    e = mg_catalog_find_by_name("dynamic-island");
    check(e && strcmp(e->key, "YlEtTtHlNesRBMal1CqRaA") == 0 && e->type == MG_TYPE_INT,
          "dynamic-island resolves to its int key");
    e = mg_catalog_find_by_name("thinning-product");
    check(e && strcmp(e->key, "0+nc/Udy4WNG8S+Q7a/s1A") == 0,
          "thinning-product key matches Device validation key");
    e = mg_catalog_find_by_name("ipad-apps");
    check(e && strcmp(e->key, "9MZ5AdH43csAUajl/dU+IQ") == 0 && e->type == MG_TYPE_ARRAY,
          "ipad-apps is the array key 9MZ5AdH43csAUajl/dU+IQ");
    e = mg_catalog_find_by_name("graphics-performance-tier");
    check(e && strcmp(e->key, "oOV1jhJbdV3AddkcCg0AEA") == 0,
          "graphics-performance-tier is the second Camera Control key");
    e = mg_catalog_find_by_name("region-sysconfig");
    check(e && strcmp(e->key, "yK+xavymRGZ3xWc1tb8XDg") == 0 && e->type == MG_TYPE_STRING,
          "region-sysconfig is the RegionInfoFromSysconfig key");
    e = mg_catalog_find_by_name("device-name");
    check(e && strcmp(e->key, "oPeik/9e8lQWMszEjbPzng") == 0 &&
          e->subkey && strcmp(e->subkey, "ArtworkDeviceProductDescription") == 0 &&
          e->type == MG_TYPE_STRING && (e->flags & MG_FLAG_NESTED_ARTWORK),
          "device-name is nested under ArtworkTraits.ArtworkDeviceProductDescription");
    e = mg_catalog_find_by_name("artwork-subtype");
    check(e && e->subkey && strcmp(e->subkey, "ArtworkDeviceSubType") == 0,
          "artwork-subtype remains nested under ArtworkDeviceSubType");
    e = mg_catalog_find_by_key("oPeik/9e8lQWMszEjbPzng");
    check(e && strcmp(e->name, "artwork-subtype") == 0,
          "raw ArtworkTraits key keeps legacy artwork-subtype resolution");
    e = mg_catalog_find_by_name("device-class-number");
    check(e && strcmp(e->key, "mtrAoWJ3gsq+I90ZnQ0vQw") == 0 && entry_has_flag(e, MG_FLAG_CACHE_DATA),
          "device-class-number is the CacheData TrollPad key mtrAoWJ3gsq+I90ZnQ0vQw");
    check(entry_has_flag(mg_catalog_find_by_name("internal-build"), MG_FLAG_CACHE_DATA),
          "internal-build is flagged cache-data");
    check(entry_has_flag(mg_catalog_find_by_name("internal-install"), MG_FLAG_CACHE_DATA),
          "internal-install is flagged cache-data");
    check(entry_has_flag(mg_catalog_find_by_name("has-internal-bundle"), MG_FLAG_CACHE_DATA),
          "has-internal-bundle is flagged cache-data");
    check(mg_catalog_find_by_name("ipad-uikit") != NULL, "ipad-uikit key is present");
    check(mg_catalog_find_by_name("medusa-floating") != NULL &&
          mg_catalog_find_by_name("medusa-overlay") != NULL &&
          mg_catalog_find_by_name("medusa-pinned") != NULL &&
          mg_catalog_find_by_name("medusa-pip") != NULL,
          "all medusa CacheExtra keys are present");

    check(mg_catalog_find_by_name("custom-device-name") == mg_catalog_find_by_name("device-name"),
          "device-name aliases resolve");
    check(mg_catalog_find_by_name("trollpad") == mg_catalog_find_by_name("device-class-number"),
          "trollpad alias resolves to device-class-number");
    check(mg_catalog_find_by_name("thinning-product-type") == mg_catalog_find_by_name("thinning-product"),
          "thinning-product-type alias resolves");
    check(mg_catalog_find_by_name("camera-control-tier") == mg_catalog_find_by_name("graphics-performance-tier"),
          "camera-control-tier alias resolves");
    check(mg_catalog_find_by_name("DYNAMIC-ISLAND") == mg_catalog_find_by_name("dynamic-island"),
          "name lookup is case-insensitive");

    check(strcmp(mg_catalog_lookup_key("device-name"), "oPeik/9e8lQWMszEjbPzng") == 0,
          "lookup_key resolves catalog names");
    check(mg_catalog_lookup_key("YlEtTtHlNesRBMal1CqRaA") != NULL,
          "lookup_key accepts catalog raw keys");
    check(strcmp(mg_catalog_lookup_key("A1b2C3d4E5f6G7h8I9j0KQ"), "A1b2C3d4E5f6G7h8I9j0KQ") == 0,
          "lookup_key accepts a valid raw base64 key");
    check(mg_catalog_lookup_key("bad key") == NULL, "lookup_key rejects whitespace");
    check(mg_catalog_lookup_key("bad!key") == NULL, "lookup_key rejects non-base64 punctuation");
    check(mg_catalog_lookup_key("") == NULL && mg_catalog_lookup_key(NULL) == NULL,
          "lookup_key rejects empty/NULL input");
    check(mg_catalog_is_valid_key("0+nc/Udy4WNG8S+Q7a/s1A"),
          "is_valid_key accepts plus/slash base64 characters");

    printf("\ntype normalization\n");
    check(mg_normalize_type("int") == MG_TYPE_INT, "int -> i");
    check(mg_normalize_type("INT") == MG_TYPE_INT, "INT -> i");
    check(mg_normalize_type("i") == MG_TYPE_INT, "i -> i");
    check(mg_normalize_type("integer") == MG_TYPE_INT, "integer -> i");
    check(mg_normalize_type("string") == MG_TYPE_STRING && mg_normalize_type("s") == MG_TYPE_STRING,
          "string/s -> s");
    check(mg_normalize_type("bool") == MG_TYPE_BOOL && mg_normalize_type("boolean") == MG_TYPE_BOOL,
          "bool/boolean -> b");
    check(mg_normalize_type("data") == MG_TYPE_DATA && mg_normalize_type("d") == MG_TYPE_DATA,
          "data/d -> d");
    check(mg_normalize_type("array") == MG_TYPE_ARRAY && mg_normalize_type("a") == MG_TYPE_ARRAY &&
          mg_normalize_type("int[]") == MG_TYPE_ARRAY && mg_normalize_type("[int]") == MG_TYPE_ARRAY,
          "array/int[]/[int] -> a");
    check(mg_normalize_type("json") == MG_TYPE_NONE && mg_normalize_type("auto") == MG_TYPE_NONE &&
          mg_normalize_type("bogus") == MG_TYPE_NONE && mg_normalize_type(NULL) == MG_TYPE_NONE &&
          mg_normalize_type("") == MG_TYPE_NONE,
          "json/auto/unknown/empty normalize to no coercion");
    check(mg_catalog_type_for("ipad-apps") == MG_TYPE_ARRAY &&
          mg_catalog_type_for("device-name") == MG_TYPE_STRING &&
          mg_catalog_type_for("internal-build") == MG_TYPE_INT,
          "catalog type lookup returns canonical chars");
    check(mg_catalog_type_for("A1b2C3d4E5f6G7h8I9j0KQ") == MG_TYPE_NONE,
          "uncatalogued raw key has no type hint");

    printf("\nwarnings\n");
    const char *w = mg_catalog_warning_for(mg_catalog_find_by_name("ipad-uikit"));
    check(contains(w, "alphanumeric") && contains(w, "softbrick"), "iPadOS UI warning names passcode/softbrick risk");
    w = mg_catalog_warning_for(mg_catalog_find_by_name("medusa-pip"));
    check(contains(w, "alphanumeric"), "medusa key carries iPadOS warning");
    w = mg_catalog_warning_for(mg_catalog_find_by_name("region-code"));
    check(contains(w, "legal"), "region key carries legal warning");
    w = mg_catalog_warning_for(mg_catalog_find_by_name("internal-install"));
    check(contains(w, "internal"), "internal key carries internal-build warning");
    w = mg_catalog_warning_for(mg_catalog_find_by_name("product-type"));
    check(contains(w, "Face ID"), "product-type carries spoofing warning");
    mg_catalog_entry cache_only = { "x", "A1b2C3d4E5f6G7h8I9j0KQ", NULL, MG_TYPE_INT, MG_FLAG_CACHE_DATA, NULL, "x" };
    w = mg_catalog_warning_for(&cache_only);
    check(contains(w, "set-cachedata"), "cache-data-only entry points at set-cachedata");
    check(mg_catalog_warning_for(NULL) == NULL, "NULL entry has no warning");

    printf("\ndevice validation\n");
    char eb[256];
    mg_validate_info info;
    check(mg_validate_device_plist("23A344", "iPhone14,7", "23A344", "iPhone14,7", &info, eb, sizeof(eb)) == 0,
          "matching build + thinning product passes");
    check(info.checked_build == 1 && info.checked_product == 1, "both checks recorded as run");
    check(mg_validate_device_plist("23A344", "iPhone14,7", "23A999", "iPhone14,7", &info, eb, sizeof(eb)) != 0,
          "CacheVersion mismatch is refused");
    check(contains(eb, "CacheVersion") && contains(eb, "23A999"), "build mismatch error names CacheVersion and value");
    check(mg_validate_device_plist("23A344", "iPhone14,7", "23A344", "iPhone15,3", &info, eb, sizeof(eb)) != 0,
          "ThinningProductType mismatch is refused");
    check(contains(eb, "ThinningProductType") && contains(eb, "iPhone15,3"), "product mismatch error names ThinningProductType");
    check(mg_validate_device_plist(NULL, "iPhone14,7", "whatever", "iPhone14,7", &info, eb, sizeof(eb)) == 0 &&
          info.checked_build == 0 && info.checked_product == 1,
          "missing device BuildVersion skips only the build check");
    check(mg_validate_device_plist("23A344", NULL, "23A344", NULL, &info, eb, sizeof(eb)) == 0 &&
          info.checked_build == 1 && info.checked_product == 0,
          "missing device ProductType skips only the product check");
    check(mg_validate_device_plist(NULL, NULL, NULL, NULL, &info, eb, sizeof(eb)) == 0 &&
          info.checked_build == 0 && info.checked_product == 0,
          "both device keys missing skips validation conservatively");
    check(mg_validate_device_plist("23A344", NULL, NULL, NULL, &info, eb, sizeof(eb)) != 0,
          "present device build with missing plist CacheVersion is refused");
    check(mg_validate_device_plist("23A344", NULL, "", NULL, &info, eb, sizeof(eb)) != 0,
          "empty plist CacheVersion is refused");
    check(mg_validate_device_plist(NULL, "iPhone14,7", NULL, NULL, &info, eb, sizeof(eb)) != 0,
          "present device ProductType with missing plist thinning key is refused");
    check(mg_validate_device_plist("", "iPhone14,7", "x", "iPhone14,7", &info, eb, sizeof(eb)) == 0 &&
          info.checked_build == 0,
          "empty device BuildVersion is treated as unavailable");

    printf("\nCacheData offset + value validation\n");
    size_t off = 0;
    check(mg_cachedata_validate_offset(0, 8) == 0, "offset 0 in 8-byte CacheData is valid");
    check(mg_cachedata_validate_offset(8, 16) == 0, "offset 8 in 16-byte CacheData is valid");
    check(mg_cachedata_validate_offset(8, 8) != 0, "offset 8 in 8-byte CacheData is out of bounds");
    check(mg_cachedata_validate_offset(4, 16) != 0, "unaligned offset is rejected");
    check(mg_cachedata_validate_offset(0, 0) != 0, "empty CacheData is rejected");
    check(mg_cachedata_validate_offset(0, 7) != 0, "CacheData shorter than one slot is rejected");
    check(mg_cachedata_validate_offset(0, MG_CACHEDATA_MAX_SIZE + 1) != 0, "implausibly huge CacheData is rejected");
    check(mg_cachedata_offset_from_index(0, 8, &off) == 0 && off == 0, "index 0 -> offset 0");
    check(mg_cachedata_offset_from_index(1, 16, &off) == 0 && off == 8, "index 1 -> offset 8");
    check(mg_cachedata_offset_from_index(2, 16, &off) != 0, "index 2 in 16-byte CacheData is rejected");
    check(mg_cachedata_offset_from_index(0xFFFF, 0x80000, &off) == 0 && off == 0x7FFF8,
          "max 16-bit index maps to 8-byte aligned offset");
    check(mg_cachedata_offset_from_index(0x10000, 0x100000, &off) != 0,
          "index wider than 16 bits is rejected");

    uint8_t cbuf[8 + MG_CACHEDATA_INDEX_OFFSET + 2];
    memset(cbuf, 0, sizeof(cbuf));
    cbuf[8 + MG_CACHEDATA_INDEX_OFFSET] = 0x03;
    cbuf[8 + MG_CACHEDATA_INDEX_OFFSET + 1] = 0x00;
    uint16_t idx = 0;
    check(mg_cachedata_index_from_const(cbuf, sizeof(cbuf), 8, &idx) == 0 && idx == 3,
          "uint16 index is read little-endian at slot+0x9a");
    check(mg_cachedata_index_from_const(cbuf, sizeof(cbuf), 0, &idx) == 0 && idx == 0,
          "slot 0 reads its own uint16 field");
    check(mg_cachedata_index_from_const(cbuf, sizeof(cbuf), 4, &idx) != 0,
          "misaligned const pointer slot is rejected");
    check(mg_cachedata_index_from_const(cbuf, sizeof(cbuf) - 1, 8, &idx) != 0,
          "const struct shorter than slot+0x9a+2 is rejected");
    check(mg_cachedata_index_from_const(NULL, sizeof(cbuf), 8, &idx) != 0,
          "NULL const section is rejected");
    check(mg_cachedata_resolve_offset(cbuf, sizeof(cbuf), 8, 32, &off, &idx) == 0 &&
          idx == 3 && off == 24,
          "resolve combines const index with CacheData bounds check");
    check(mg_cachedata_resolve_offset(cbuf, sizeof(cbuf), 8, 24, &off, &idx) != 0,
          "resolve fails closed when computed offset exceeds CacheData");

    uint8_t enc[8];
    mg_cachedata_encode_value(0x0102030405060708LL, enc);
    check(enc[0] == 0x08 && enc[1] == 0x07 && enc[7] == 0x01, "value encodes little-endian 8-byte slot");
    check(mg_cachedata_decode_value(enc) == 0x0102030405060708LL, "value decodes little-endian");
    mg_cachedata_encode_value(-1, enc);
    check(enc[0] == 0xFF && enc[7] == 0xFF && mg_cachedata_decode_value(enc) == -1,
          "negative values round-trip as 64-bit two's complement");
    mg_cachedata_encode_value(INT64_MIN, enc);
    check(mg_cachedata_decode_value(enc) == INT64_MIN, "INT64_MIN round-trips");

    uint8_t data[24];
    memset(data, 0xAA, sizeof(data));
    int64_t got = 0;
    check(mg_cachedata_write_value(data, sizeof(data), 8, 42) == 0, "write value at aligned in-bounds offset");
    check(mg_cachedata_read_value(data, sizeof(data), 8, &got) == 0 && got == 42,
          "read-back sees written value");
    check(data[0] == 0xAA && data[7] == 0xAA && data[16] == 0xAA,
          "write touches only the 8-byte slot");
    check(mg_cachedata_write_value(data, sizeof(data), 12, 1) != 0, "write rejects unaligned offset");
    check(mg_cachedata_write_value(data, sizeof(data), 24, 1) != 0, "write rejects out-of-bounds offset");
    check(mg_cachedata_read_value(data, sizeof(data), 20, &got) != 0, "read rejects partial slot");
    check(mg_cachedata_read_value(NULL, sizeof(data), 0, &got) != 0, "read rejects NULL buffer");

    printf("\npointer matching\n");
    uintptr_t target = (uintptr_t)0x0000000123456780ULL;
    check(mg_pointer_matches((uint64_t)target, target) == 1, "raw pointer matches");
    check(mg_pointer_matches((uint64_t)target | 0x8F00000000000000ULL, target) == 1,
          "PAC-signed pointer matches on low 48 address bits");
    check(mg_pointer_matches((uint64_t)(target ^ 0x1000ULL), target) == 0,
          "different address does not match");
    check(mg_pointer_matches(0, target) == 0, "NULL stored pointer does not match nonzero target");

    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
