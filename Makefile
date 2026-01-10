LICENSE_TYPE   := "apache"
LICENSE_HOLDER := "Unibg Seclab (https://seclab.unibg.it)"

OUTPUT := .output
CLANG ?= clang
LIBBPF_SRC := $(abspath third_party/libbpf/src)
BPFTOOL_SRC := $(abspath third_party/bpftool/src)
LIBBPF_OBJ := $(abspath $(OUTPUT)/libbpf.a)
BPFTOOL_OUTPUT ?= $(abspath $(OUTPUT)/bpftool)
BPFTOOL ?= $(BPFTOOL_OUTPUT)/bootstrap/bpftool
LIBBLAZESYM_SRC := $(abspath third_party/blazesym)
LIBBLAZESYM_INC := $(abspath $(LIBBLAZESYM_SRC)/capi/include)
LIBBLAZESYM_OBJ := $(abspath $(OUTPUT)/libblazesym_c.a)
LIBCJSON_SRC := $(abspath third_party/cJSON)
LIBCJSON_OBJ := $(abspath $(OUTPUT)/libcjson.a)
LIBSECCOMP_SRC := $(abspath third_party/libseccomp)
LIBSECCOMP_OUT := $(abspath $(OUTPUT)/seccomp)
LIBSECCOMP_INC := $(LIBSECCOMP_OUT)/include
LIBSECCOMP_OBJ := $(LIBSECCOMP_OUT)/lib/libseccomp.a
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' \
			 | sed 's/arm.*/arm/' \
			 | sed 's/aarch64/arm64/' \
			 | sed 's/ppc64le/powerpc/' \
			 | sed 's/mips.*/mips/' \
			 | sed 's/riscv64/riscv/' \
			 | sed 's/loongarch64/loongarch/')
VMLINUX := third_party/vmlinux/$(ARCH)/vmlinux.h
# Use our own libbpf API headers and Linux UAPI headers distributed with
# libbpf to avoid dependency on system-wide headers, which could be missing or
# outdated
INCLUDES := -Iinclude -I$(OUTPUT) -I$(LIBBLAZESYM_INC) -I$(LIBSECCOMP_INC) -Ithird_party/libbpf/include/uapi -I$(dir $(VMLINUX))
CFLAGS := -g -Wall
ALL_LDFLAGS := $(LDFLAGS) $(EXTRA_LDFLAGS)

CARGO ?= $(shell which cargo)
ifeq ($(strip $(CARGO)),)
BZS_APPS :=
else
BZS_APPS := syscomb syscomb-client syscomb-server
APPS += $(BZS_APPS)
# Required by libblazesym
ALL_LDFLAGS += -lrt -ldl -lpthread -lm
endif

# Get Clang's default includes on this system. We'll explicitly add these dirs
# to the includes list when compiling with `-target bpf` because otherwise some
# architecture-specific dirs will be "missing" on some architectures/distros -
# headers such as asm/types.h, asm/byteorder.h, asm/socket.h, asm/sockios.h,
# sys/cdefs.h etc. might be missing.
#
# Use '-idirafter': Don't interfere with include mechanics except where the
# build would have failed anyways.
CLANG_BPF_SYS_INCLUDES ?= $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

ifeq ($(V),1)
	Q =
	msg =
else
	Q = @
	msg = @printf '  %-8s %s%s\n'					\
		      "$(1)"						\
		      "$(patsubst $(abspath $(OUTPUT))/%,%,$(2))"	\
		      "$(if $(3), $(3))";
	MAKEFLAGS += --no-print-directory
endif

define allow-override
  $(if $(or $(findstring environment,$(origin $(1))),\
            $(findstring command line,$(origin $(1)))),,\
    $(eval $(1) = $(2)))
endef

$(call allow-override,CC,$(CROSS_COMPILE)cc)
$(call allow-override,LD,$(CROSS_COMPILE)ld)

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	$(call msg,CLEAN)
	$(Q)rm -rf $(OUTPUT) $(APPS)

.PHONY: addlicense
addlicense:
	go install github.com/google/addlicense@latest
	$(shell go env GOPATH)/bin/addlicense -c $(LICENSE_HOLDER) -l $(LICENSE_TYPE) -s=only -ignore **/.output/** -v benchmark doc enforcement example tracing

$(OUTPUT) $(OUTPUT)/cJSON $(LIBSECCOMP_OUT) $(OUTPUT)/libbpf $(BPFTOOL_OUTPUT):
	$(call msg,MKDIR,$@)
	$(Q)mkdir -p $@

# Build libbpf
$(LIBBPF_OBJ): $(wildcard $(LIBBPF_SRC)/*.[ch] $(LIBBPF_SRC)/Makefile) | $(OUTPUT)/libbpf
	$(call msg,LIB,$@)
	$(Q)$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1		      \
		    OBJDIR=$(dir $@)/libbpf DESTDIR=$(dir $@)		      \
		    INCLUDEDIR= LIBDIR= UAPIDIR=			      \
		    install

# Build bpftool
$(BPFTOOL): | $(BPFTOOL_OUTPUT)
	$(call msg,BPFTOOL,$@)
	$(Q)$(MAKE) ARCH= CROSS_COMPILE= OUTPUT=$(BPFTOOL_OUTPUT)/ -C $(BPFTOOL_SRC) bootstrap

# Build blazesym
$(LIBBLAZESYM_SRC)/target/release/libblazesym_c.a:
	$(Q)cd $(LIBBLAZESYM_SRC) && $(CARGO) build --package=blazesym-c --release

$(LIBBLAZESYM_OBJ): $(LIBBLAZESYM_SRC)/target/release/libblazesym_c.a | $(OUTPUT)
	$(call msg,LIB, $@)
	$(Q)cp $(LIBBLAZESYM_SRC)/target/release/libblazesym_c.a $@

# Build cJSON
$(LIBCJSON_OBJ): | $(OUTPUT)/cJSON
	$(call msg,LIB,$@)
	$(Q)$(MAKE) -C $(LIBCJSON_SRC) static
	$(Q)cp -a $(LIBCJSON_SRC)/cJSON.h $(OUTPUT)/cJSON
	$(Q)cp -a $(LIBCJSON_SRC)/libcjson.a $(LIBCJSON_OBJ)

# Build libseccomp
$(LIBSECCOMP_OBJ): | $(LIBSECCOMP_OUT)
	$(call msg,LIB,$@)
	$(Q)cd $(LIBSECCOMP_SRC); ./autogen.sh; ./configure --prefix=$(LIBSECCOMP_OUT) --bindir=/bin --docdir=/doc --libdir=/lib --includedir=/include --mandir=/man
	$(Q)$(MAKE) -C $(LIBSECCOMP_SRC) DESTDIR=$(LIBSECCOMP_OUT) install

# Build BPF code
$(OUTPUT)/%.bpf.o: src/%.bpf.c $(LIBBPF_OBJ) $(wildcard %.h) $(VMLINUX) | $(OUTPUT) $(BPFTOOL)
	$(call msg,BPF,$@)
	$(Q)$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)	$(CLANG_FLAGS)	      \
		     $(INCLUDES) $(CLANG_BPF_SYS_INCLUDES)		      \
		     -c $(filter %.c,$^) -o $(patsubst %.bpf.o,%.tmp.bpf.o,$@)
	$(Q)$(BPFTOOL) gen object $@ $(patsubst %.bpf.o,%.tmp.bpf.o,$@)

# Generate BPF skeletons
$(OUTPUT)/%.skel.h: $(OUTPUT)/%.bpf.o | $(OUTPUT) $(BPFTOOL)
	$(call msg,GEN-SKEL,$@)
	$(Q)$(BPFTOOL) gen skeleton $< > $@

# Build user-space code
$(patsubst %,$(OUTPUT)/%.o,$(APPS)): %.o: $(OUTPUT)/syscomb.skel.h

$(OUTPUT)/%.o: src/%.c $(wildcard %.h) | $(OUTPUT) $(LIBBLAZESYM_OBJ) $(LIBCJSON_OBJ) $(LIBSECCOMP_OBJ)
	$(call msg,CC,$@)
	$(Q)$(CC) $(CFLAGS) $(INCLUDES) -c $(filter %.c,$^) -o $@

# Build application binary
$(APPS): %: $(OUTPUT)/%.o $(OUTPUT)/cli.o $(OUTPUT)/hashmap.o $(OUTPUT)/ipc.o $(OUTPUT)/pinning.o $(OUTPUT)/policy.o $(OUTPUT)/probes.o $(OUTPUT)/session_mgmt.o $(OUTPUT)/server-cli.o $(OUTPUT)/task.o $(OUTPUT)/utils.o $(LIBBLAZESYM_OBJ) $(LIBBPF_OBJ) $(LIBCJSON_OBJ) $(LIBSECCOMP_OBJ) | $(OUTPUT)
	$(call msg,BINARY,$@)
	$(Q)$(CC) $(CFLAGS) $^ $(ALL_LDFLAGS) -lelf -lz -o $@

# delete failed targets
.DELETE_ON_ERROR:

# keep intermediate (.skel.h, .bpf.o, etc) targets
.SECONDARY:
