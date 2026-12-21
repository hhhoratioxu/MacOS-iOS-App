#ifndef AETHER_FFI_H
#define AETHER_FFI_H

#include <stddef.h>

int aether_start(const char *config_path, char *err_ptr, size_t err_len);
void aether_stop(void);
char *aether_status_json(void);
void aether_string_free(char *ptr);

#endif
