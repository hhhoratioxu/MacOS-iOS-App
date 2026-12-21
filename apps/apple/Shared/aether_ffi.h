#ifndef AETHER_FFI_H
#define AETHER_FFI_H

#include <stdint.h>

int32_t aether_validate(const char *yaml);
int32_t aether_start(const char *yaml);
char *aether_last_status(void);
void aether_string_free(char *ptr);

#endif
