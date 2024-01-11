$(call allow-override,CC,$(CROSS_COMPILE)cc)

APPS = loop subprocess

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	rm $(APPS)

%: %.c
	$(CC) $< -Wall -g -o $@

