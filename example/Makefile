$(call allow-override,CC,$(CROSS_COMPILE)cc)

APPS = loop loop-with-funcs subprocess subprocess-nanosleep-loop

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	rm $(APPS)

%: %.c
	$(CC) $< -Wall -g -o $@

