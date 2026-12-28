TLS_DIR := vendor/mbedtls-3.6.8
TLS_FLAGS := -Isrc -I$(TLS_DIR)/include -DMBEDTLS_CONFIG_FILE='"lan_tls_config.h"'
TLS_SOURCES := $(sort $(wildcard $(TLS_DIR)/library/*.c))
TLS_OBJECTS := $(patsubst $(TLS_DIR)/library/%.c,build/tls/%.o,$(TLS_SOURCES))

build/tls/%.o: $(TLS_DIR)/library/%.c src/lan_tls_config.h tools/tls.mk
	@mkdir -p build/tls
	@$(CC) $(TLS_FLAGS) -O2 -MMD -MP -c "$<" -o "$@"

-include $(TLS_OBJECTS:.o=.d)
