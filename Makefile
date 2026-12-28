ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := seqmgr.elf
CFLAGS := -Wall -Wextra -Wconversion -Wformat=2 -Wshadow -O2 -pthread
SDK_LD := $(PS5_PAYLOAD_SDK)/ldscripts/elf_x86_64.x
LOCAL_LD := build/seqmgr.ld
LDFLAGS := -Wl,--script,$(LOCAL_LD) -pthread -lSceUserService -lSceSystemService

all: verify
include tools/tls.mk

.PHONY: all verify host-test lan-test clean
verify: $(ELF)
	python3 tests/verify_elf.py $(ELF)

lan-test:
	sh tests/run_lan.sh

host-test:
	sh tests/run_host.sh

# LLD inherits the last PHDR list for orphan sections. Stop PT_DYNAMIC
# after .dynamic without changing the SDK installation or page layout.
$(LOCAL_LD): $(SDK_LD) Makefile
	mkdir -p build
	awk '{ print } /: ph_rodata : ph_dyn/ { print "    .dynsym : { *(.dynsym) } : ph_rodata"; seen++ } END { if (seen != 1) exit 1 }' "$<" > "$@.tmp"
	mv "$@.tmp" "$@"

$(ELF): $(LOCAL_LD) $(TLS_OBJECTS) src/lan.h src/browser_auth.h src/unlock.h src/seqmgr.c src/icon_data.h src/web_ui.h src/tile_png.h
	$(CC) $(CFLAGS) $(TLS_FLAGS) -o $@ src/seqmgr.c $(TLS_OBJECTS) $(LDFLAGS)

clean:
	rm -f $(ELF)
