CC = gcc
CFLAGS = -O3

OUTPUT := .output
LIBSECCOMP_SRC := $(abspath ../../third_party/libseccomp)
LIBSECCOMP_OUT := $(abspath $(OUTPUT)/seccomp)
LIBSECCOMP_INC := $(LIBSECCOMP_OUT)/include
LIBSECCOMP_OBJ := $(LIBSECCOMP_OUT)/lib/libseccomp.a

INCLUDES := -I$(LIBSECCOMP_INC)

APPS:= trace_unotify enforce

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	$(call msg,CLEAN)
	$(Q)rm -rf $(OUTPUT) $(APPS)

$(OUTPUT) $(LIBSECCOMP_OUT):
	$(call msg,MKDIR,$@)
	$(Q)mkdir -p $@

# Build libseccomp
$(LIBSECCOMP_OBJ): | $(LIBSECCOMP_OUT)
	$(call msg,LIB,$@)
	$(Q)cd $(LIBSECCOMP_SRC); ./autogen.sh; ./configure --prefix=$(LIBSECCOMP_OUT) --bindir=/bin --docdir=/doc --libdir=/lib --includedir=/include --mandir=/man
	$(Q)$(MAKE) -C $(LIBSECCOMP_SRC) DESTDIR=$(LIBSECCOMP_OUT) install

$(OUTPUT)/%.o: %.c | $(OUTPUT) $(LIBSECCOMP_OBJ)
	$(CC) -c -o $@ $< $(CFLAGS) $(INCLUDES)

trace_unotify: $(OUTPUT)/trace_unotify.o
	$(CC) $(CFLAGS) -o $@ $^

enforce: $(OUTPUT)/enforce.o $(LIBSECCOMP_OBJ) | $(OUTPUT)
	$(CC) $(CFLAGS) -o $@ $^
