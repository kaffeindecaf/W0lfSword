#ifndef MG_CATALOG_H
#define MG_CATALOG_H

#include <stddef.h>
#include <stdint.h>

#define MG_TYPE_NONE 0
#define MG_TYPE_INT 'i'
#define MG_TYPE_STRING 's'
#define MG_TYPE_BOOL 'b'
#define MG_TYPE_DATA 'd'
#define MG_TYPE_ARRAY 'a'

#define MG_FLAG_CACHE_DATA (1u << 0)
#define MG_FLAG_NESTED_ARTWORK (1u << 1)
#define MG_FLAG_WARN_IPADOS (1u << 2)
#define MG_FLAG_WARN_REGION (1u << 3)
#define MG_FLAG_WARN_INTERNAL (1u << 4)
#define MG_FLAG_WARN_SPOOF (1u << 5)
#define MG_FLAG_WARN_AI (1u << 6)

typedef struct {
    const char *name;
    const char *key;
    const char *subkey;
    char type;
    unsigned flags;
    const char *aliases;
    const char *desc;
} mg_catalog_entry;

extern const mg_catalog_entry mg_catalog_table[];
extern const size_t mg_catalog_count;

const mg_catalog_entry *mg_catalog_find(const char *name_or_key);
const mg_catalog_entry *mg_catalog_find_by_name(const char *name);
const mg_catalog_entry *mg_catalog_find_by_key(const char *key);
const char *mg_catalog_lookup_key(const char *name_or_key);
char mg_catalog_type_for(const char *name_or_key);
char mg_normalize_type(const char *type);
int mg_catalog_is_valid_key(const char *key);
const char *mg_catalog_warning_for(const mg_catalog_entry *entry);

typedef struct {
    int checked_build;
    int checked_product;
} mg_validate_info;

int mg_validate_device_plist(const char *device_build,
                             const char *device_product,
                             const char *plist_cache_version,
                             const char *plist_thinning_product,
                             mg_validate_info *info,
                             char *errbuf, size_t errlen);

#define MG_CACHEDATA_SLOT_SIZE 8u
#define MG_CACHEDATA_INDEX_OFFSET 0x9au
#define MG_CACHEDATA_MAX_SIZE (16u * 1024u * 1024u)

int mg_cachedata_offset_from_index(uint32_t index, size_t cachedata_len, size_t *out_offset);
int mg_cachedata_index_from_const(const uint8_t *const_bytes, size_t const_len,
                                  size_t slot_offset, uint16_t *out_index);
int mg_cachedata_resolve_offset(const uint8_t *const_bytes, size_t const_len,
                                size_t slot_offset, size_t cachedata_len,
                                size_t *out_offset, uint16_t *out_index);
int mg_cachedata_validate_offset(size_t offset, size_t cachedata_len);
void mg_cachedata_encode_value(int64_t value, uint8_t out[8]);
int64_t mg_cachedata_decode_value(const uint8_t in[8]);
int mg_cachedata_read_value(const uint8_t *bytes, size_t len, size_t offset, int64_t *out_value);
int mg_cachedata_write_value(uint8_t *bytes, size_t len, size_t offset, int64_t value);
int mg_pointer_matches(uint64_t stored, uintptr_t target);

#endif
