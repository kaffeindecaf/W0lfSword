#include "mg_catalog.h"

#include <stdio.h>
#include <string.h>

const mg_catalog_entry mg_catalog_table[] = {
    { "dynamic-island", "YlEtTtHlNesRBMal1CqRaA", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsDynamicIsland" },
    { "always-on-time", "j8/Omm6s1lsmTDFsXjsBfA", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsAlwaysOnTime" },
    { "always-on-display", "2OOJf1VhaM7NxfRok3HbWQ", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsAlwaysOnDisplay" },
    { "aod-vibrancy", "ykpu7qyhqFweVMKtxNylWA", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsAODVibrancy" },
    { "charge-limit-80", "37NVydb//GP/GrhuTN+exg", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupports80ChargeLimit" },
    { "boot-chime", "QHxt+hGLaBPbQJbXiUJX3w", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsBootChime" },
    { "apple-pencil", "yhHcB0iH0d1XzPO/CFd3ow", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsApplePencil" },
    { "tap-to-wake", "yZf3GTRMGTuwSV/lD7Cagw", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsTapToWake" },
    { "camera-button", "CwvKxM2cEogD3p+HYgaW0Q", NULL, MG_TYPE_INT, 0, NULL, "CameraButtonCapability" },
    { "action-button", "cT44WE1EohiwRzhsZ8xEsw", NULL, MG_TYPE_INT, 0, NULL, "RingerButtonCapability" },
    { "collision-sos", "HCzWusHQwZDea6nNhaKndw", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsCollisionSOS" },
    { "pulse-width-max", "6IejgN+1Fmu5/QrZFOIeNw", NULL, MG_TYPE_INT, 0, NULL, "DeviceSupportsPulseWidthMaximization" },
    { "internal-build", "LBJfwOEzExRxzlAnSuI7eg", NULL, MG_TYPE_INT, MG_FLAG_CACHE_DATA | MG_FLAG_WARN_INTERNAL, "internal-storage", "InternalBuild (storage info in Settings)" },
    { "internal-install", "EqrsVvjcYDdxHBiQmGhAWw", NULL, MG_TYPE_INT, MG_FLAG_CACHE_DATA | MG_FLAG_WARN_INTERNAL, "internal-features", "apple-internal-install (Metal HUD etc)" },
    { "generative-models", "A62OafQ85EJAiiqKn4agtg", NULL, MG_TYPE_INT, MG_FLAG_WARN_AI, NULL, "DeviceSupportsGenerativeModelSystems (AI gating)" },
    { "research-fuse", "XYlJKKkj2hztRP1NWWnhlw", NULL, MG_TYPE_INT, 0, NULL, "ResearchFuse" },
    { "region-code", "h63QSdBCiT/z0WU6rdQv6Q", NULL, MG_TYPE_STRING, MG_FLAG_WARN_REGION, "region", "RegionCode (e.g. LL)" },
    { "product-type", "h9jDsbgj7xIVeIQ8S3/X3Q", NULL, MG_TYPE_STRING, MG_FLAG_WARN_SPOOF, NULL, "ProductType (e.g. iPhone15,3 - device spoof)" },
    { "device-class", "+3Uf0Pm5F8Xy7Onyvko0vA", NULL, MG_TYPE_STRING, 0, NULL, "DeviceClass (iPhone/iPad)" },
    { "thinning-product", "0+nc/Udy4WNG8S+Q7a/s1A", NULL, MG_TYPE_STRING, 0, "thinning-product-type", "ThinningProductType" },
    { "liquid-glass-lpm", "SAGvsp6O6kAQ4fEfDJpC4Q", NULL, MG_TYPE_INT, 0, NULL, "Liquid Glass low-power-mode UI" },
    { "region-info", "zHeENZu+wbg7PUprwNwBWg", NULL, MG_TYPE_STRING, MG_FLAG_WARN_REGION, NULL, "RegionInfo (e.g. LL/A)" },
    { "has-internal-bundle", "Oji6HRoPi7rH7HPdWVakuw", NULL, MG_TYPE_INT, MG_FLAG_CACHE_DATA | MG_FLAG_WARN_INTERNAL, NULL, "HasInternalSettingsBundle" },
    { "stage-manager", "qeaj75wk3HF4DwQ8qbIi7g", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "DeviceSupportsEnhancedMultitasking (Stage Manager)" },
    { "medusa-floating", "mG0AnH/Vy1veoqoLRAIgTA", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "MedusaFloatingLiveAppCapability (iPadOS)" },
    { "medusa-overlay", "UCG5MkVahJxG1YULbbd5Bg", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "MedusaOverlayAppCapability (iPadOS)" },
    { "medusa-pinned", "ZYqko/XM5zD3XBfN5RmaXA", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "MedusaPinnedAppCapability (iPadOS)" },
    { "medusa-pip", "nVh/gwNpy7Jv1NOk00CMrw", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "MedusaPIPCapability (iPadOS)" },
    { "ipad-uikit", "uKc7FPnEO++lVhHWHFlGbQ", NULL, MG_TYPE_INT, MG_FLAG_WARN_IPADOS, NULL, "iPad UI idiom (TrollPad family)" },
    { "ipad-apps", "9MZ5AdH43csAUajl/dU+IQ", NULL, MG_TYPE_ARRAY, 0, "ipados-apps,allow-ipados-apps,ipad-app-install", "Allow installing iPadOS apps (int array, e.g. [1,2])" },
    { "graphics-performance-tier", "oOV1jhJbdV3AddkcCg0AEA", NULL, MG_TYPE_INT, 0, "camera-control-tier,apple-graphics-performance-tier", "apple-graphics-performance-tier (second Camera Control key)" },
    { "region-sysconfig", "yK+xavymRGZ3xWc1tb8XDg", NULL, MG_TYPE_STRING, MG_FLAG_WARN_REGION, "region-info-from-sysconfig", "RegionInfoFromSysconfig (e.g. LL/A)" },
    { "device-class-number", "mtrAoWJ3gsq+I90ZnQ0vQw", NULL, MG_TYPE_INT, MG_FLAG_CACHE_DATA | MG_FLAG_WARN_IPADOS, "device-class-num,trollpad-device-class,trollpad,ipad-uikit-device-class", "DeviceClassNumber in CacheData (1=iPhone, 3=iPad/TrollPad)" },
    { "artwork-subtype", "oPeik/9e8lQWMszEjbPzng", "ArtworkDeviceSubType", MG_TYPE_INT, MG_FLAG_NESTED_ARTWORK, NULL, "ArtworkTraits.ArtworkDeviceSubType (nested)" },
    { "device-name", "oPeik/9e8lQWMszEjbPzng", "ArtworkDeviceProductDescription", MG_TYPE_STRING, MG_FLAG_NESTED_ARTWORK, "custom-device-name,device-model-name,artwork-device-product-description,artwork-device-name", "ArtworkTraits.ArtworkDeviceProductDescription (custom device name)" },
};

const size_t mg_catalog_count = sizeof(mg_catalog_table) / sizeof(mg_catalog_table[0]);

static int mg_ascii_lower(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A' + 'a';
    return c;
}

static int mg_ascii_ieq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = mg_ascii_lower((unsigned char)a[i]);
        int cb = mg_ascii_lower((unsigned char)b[i]);
        if (ca != cb) return 0;
        if (ca == 0) return 1;
    }
    return 1;
}

static int mg_ascii_ieq_str(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb) return 0;
    return mg_ascii_ieq(a, b, la);
}

static int mg_alias_matches(const char *aliases, const char *name) {
    if (!aliases || !name) return 0;
    const char *p = aliases;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == strlen(name) && mg_ascii_ieq(p, name, len)) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

int mg_catalog_is_valid_key(const char *key) {
    if (!key || !*key) return 0;
    size_t len = strlen(key);
    if (len == 0 || len > 128) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '+' || c == '/' ||
                 c == '=' || c == '-' || c == '_';
        if (!ok) return 0;
    }
    return 1;
}

const mg_catalog_entry *mg_catalog_find_by_name(const char *name) {
    if (!name || !*name) return NULL;
    for (size_t i = 0; i < mg_catalog_count; i++) {
        const mg_catalog_entry *e = &mg_catalog_table[i];
        if (mg_ascii_ieq_str(e->name, name)) return e;
        if (mg_alias_matches(e->aliases, name)) return e;
    }
    return NULL;
}

const mg_catalog_entry *mg_catalog_find_by_key(const char *key) {
    if (!key || !*key) return NULL;
    for (size_t i = 0; i < mg_catalog_count; i++) {
        const mg_catalog_entry *e = &mg_catalog_table[i];
        if (e->key && strcmp(e->key, key) == 0) return e;
    }
    return NULL;
}

const mg_catalog_entry *mg_catalog_find(const char *name_or_key) {
    if (!name_or_key || !*name_or_key) return NULL;
    const mg_catalog_entry *e = mg_catalog_find_by_name(name_or_key);
    if (e) return e;
    return mg_catalog_find_by_key(name_or_key);
}

const char *mg_catalog_lookup_key(const char *name_or_key) {
    if (!name_or_key || !*name_or_key) return NULL;
    const mg_catalog_entry *e = mg_catalog_find(name_or_key);
    if (e) return e->key;
    if (mg_catalog_is_valid_key(name_or_key)) return name_or_key;
    return NULL;
}

char mg_catalog_type_for(const char *name_or_key) {
    const mg_catalog_entry *e = mg_catalog_find(name_or_key);
    return e ? e->type : MG_TYPE_NONE;
}

char mg_normalize_type(const char *type) {
    if (!type || !*type) return MG_TYPE_NONE;
    if (mg_ascii_ieq_str(type, "i") || mg_ascii_ieq_str(type, "int") ||
        mg_ascii_ieq_str(type, "integer") || mg_ascii_ieq_str(type, "number") ||
        mg_ascii_ieq_str(type, "nsnumber")) return MG_TYPE_INT;
    if (mg_ascii_ieq_str(type, "s") || mg_ascii_ieq_str(type, "str") ||
        mg_ascii_ieq_str(type, "string") || mg_ascii_ieq_str(type, "nsstring")) return MG_TYPE_STRING;
    if (mg_ascii_ieq_str(type, "b") || mg_ascii_ieq_str(type, "bool") ||
        mg_ascii_ieq_str(type, "boolean")) return MG_TYPE_BOOL;
    if (mg_ascii_ieq_str(type, "d") || mg_ascii_ieq_str(type, "data") ||
        mg_ascii_ieq_str(type, "bytes") || mg_ascii_ieq_str(type, "nsdata") ||
        mg_ascii_ieq_str(type, "base64")) return MG_TYPE_DATA;
    if (mg_ascii_ieq_str(type, "a") || mg_ascii_ieq_str(type, "arr") ||
        mg_ascii_ieq_str(type, "array") || mg_ascii_ieq_str(type, "int[]") ||
        mg_ascii_ieq_str(type, "[int]") || mg_ascii_ieq_str(type, "intarray") ||
        mg_ascii_ieq_str(type, "array<int>")) return MG_TYPE_ARRAY;
    return MG_TYPE_NONE;
}

const char *mg_catalog_warning_for(const mg_catalog_entry *entry) {
    if (!entry) return NULL;
    if (entry->flags & MG_FLAG_WARN_IPADOS)
        return "WARNING: iPadOS UI/TrollPad can softbrick with an alphanumeric passcode; never disable 'Show Dock in Stage Manager' (bootloop on rotation); expect instability and broken apps.";
    if (entry->flags & MG_FLAG_WARN_REGION)
        return "WARNING: changing region/region restrictions may violate local laws; you may face legal action. Use at your own risk.";
    if (entry->flags & MG_FLAG_WARN_INTERNAL)
        return "WARNING: internal flags may break device functionality (App Store installs, Settings/storage); issues are more likely on iPadOS.";
    if (entry->flags & MG_FLAG_WARN_SPOOF)
        return "WARNING: device model spoofing can break Face ID and other features; unspoof carefully and do not reopen Apple Intelligence/Siri settings after unspoofing.";
    if (entry->flags & MG_FLAG_WARN_AI)
        return "WARNING: Apple Intelligence gating also depends on Apple servers; device spoofing may break Face ID.";
    if (entry->flags & MG_FLAG_CACHE_DATA)
        return "NOTE: this key is stored in the CacheData blob; use set-cachedata (offset is resolved from libMobileGestalt and validated fail-closed).";
    return NULL;
}

int mg_validate_device_plist(const char *device_build,
                             const char *device_product,
                             const char *plist_cache_version,
                             const char *plist_thinning_product,
                             mg_validate_info *info,
                             char *errbuf, size_t errlen) {
    if (info) {
        info->checked_build = 0;
        info->checked_product = 0;
    }
    if (errbuf && errlen) errbuf[0] = '\0';

    if (device_build && device_build[0]) {
        if (info) info->checked_build = 1;
        if (!plist_cache_version || !plist_cache_version[0]) {
            snprintf(errbuf, errlen,
                     "plist is missing CacheVersion; device BuildVersion=%s",
                     device_build);
            return -1;
        }
        if (strcmp(device_build, plist_cache_version) != 0) {
            snprintf(errbuf, errlen,
                     "CacheVersion mismatch: device BuildVersion=%s, plist CacheVersion=%s",
                     device_build, plist_cache_version);
            return -1;
        }
    }

    if (device_product && device_product[0]) {
        if (info) info->checked_product = 1;
        if (!plist_thinning_product || !plist_thinning_product[0]) {
            snprintf(errbuf, errlen,
                     "plist is missing ThinningProductType (0+nc/Udy4WNG8S+Q7a/s1A); device ProductType=%s",
                     device_product);
            return -1;
        }
        if (strcmp(device_product, plist_thinning_product) != 0) {
            snprintf(errbuf, errlen,
                     "ThinningProductType mismatch: device ProductType=%s, plist ThinningProductType=%s",
                     device_product, plist_thinning_product);
            return -1;
        }
    }
    return 0;
}

int mg_cachedata_validate_offset(size_t offset, size_t cachedata_len) {
    if (cachedata_len == 0 || cachedata_len > MG_CACHEDATA_MAX_SIZE) return -1;
    if ((offset % MG_CACHEDATA_SLOT_SIZE) != 0) return -1;
    if (offset > cachedata_len) return -1;
    if (cachedata_len - offset < MG_CACHEDATA_SLOT_SIZE) return -1;
    return 0;
}

int mg_cachedata_offset_from_index(uint32_t index, size_t cachedata_len, size_t *out_offset) {
    if (index > 0xFFFFu) return -1;
    size_t off = (size_t)index * (size_t)MG_CACHEDATA_SLOT_SIZE;
    if (mg_cachedata_validate_offset(off, cachedata_len) != 0) return -1;
    if (out_offset) *out_offset = off;
    return 0;
}

int mg_cachedata_index_from_const(const uint8_t *const_bytes, size_t const_len,
                                  size_t slot_offset, uint16_t *out_index) {
    if (!const_bytes) return -1;
    if ((slot_offset % 8u) != 0) return -1;
    if (slot_offset > const_len) return -1;
    if (const_len - slot_offset < MG_CACHEDATA_INDEX_OFFSET + 2u) return -1;
    size_t p = slot_offset + MG_CACHEDATA_INDEX_OFFSET;
    uint16_t idx = (uint16_t)const_bytes[p] |
                   (uint16_t)((uint16_t)const_bytes[p + 1] << 8);
    if (out_index) *out_index = idx;
    return 0;
}

int mg_cachedata_resolve_offset(const uint8_t *const_bytes, size_t const_len,
                                size_t slot_offset, size_t cachedata_len,
                                size_t *out_offset, uint16_t *out_index) {
    uint16_t idx = 0;
    if (mg_cachedata_index_from_const(const_bytes, const_len, slot_offset, &idx) != 0)
        return -1;
    size_t off = 0;
    if (mg_cachedata_offset_from_index((uint32_t)idx, cachedata_len, &off) != 0)
        return -1;
    if (out_offset) *out_offset = off;
    if (out_index) *out_index = idx;
    return 0;
}

void mg_cachedata_encode_value(int64_t value, uint8_t out[8]) {
    uint64_t u = (uint64_t)value;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(u >> (8 * i));
}

int64_t mg_cachedata_decode_value(const uint8_t in[8]) {
    uint64_t u = 0;
    for (int i = 0; i < 8; i++) u |= ((uint64_t)in[i]) << (8 * i);
    return (int64_t)u;
}

int mg_cachedata_read_value(const uint8_t *bytes, size_t len, size_t offset, int64_t *out_value) {
    if (!bytes) return -1;
    if (mg_cachedata_validate_offset(offset, len) != 0) return -1;
    uint8_t tmp[8];
    memcpy(tmp, bytes + offset, 8);
    if (out_value) *out_value = mg_cachedata_decode_value(tmp);
    return 0;
}

int mg_cachedata_write_value(uint8_t *bytes, size_t len, size_t offset, int64_t value) {
    if (!bytes) return -1;
    if (mg_cachedata_validate_offset(offset, len) != 0) return -1;
    uint8_t tmp[8];
    mg_cachedata_encode_value(value, tmp);
    memcpy(bytes + offset, tmp, 8);
    return 0;
}

int mg_pointer_matches(uint64_t stored, uintptr_t target) {
    uint64_t t = (uint64_t)target;
    if (stored == t) return 1;
    const uint64_t mask = 0x0000FFFFFFFFFFFFULL;
    if ((t & mask) == 0) return 0;
    return (stored & mask) == (t & mask);
}
