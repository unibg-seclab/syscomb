$(call allow-override,CC,$(CROSS_COMPILE)cc)

APPS = bitmap.so bitmap_enforce.so

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	rm $(APPS)

%.so: %.c
	$(CC) $< -lsyscall_intercept -fpic -shared -o $@

.PHONY: clean_times
clean_times:
	rm *.txt
