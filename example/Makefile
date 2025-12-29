$(call allow-override,CC,$(CROSS_COMPILE)cc)

APPS = empty escape-by-map escape-by-perf list_fds loop loop-with-funcs subprocess subprocess-nanosleep-loop stack-app

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	rm $(APPS)

%: %.c
	$(CC) $< -Wall -g -o $@

