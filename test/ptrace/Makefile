CC = gcc
CFLAGS = -O3

APPS:= trace enforce

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	$(call msg,CLEAN)
	$(Q)rm -rf $(APPS) $(foreach app,$(APPS),$(app).o)

%.o: %.c
	$(CC) -c -o $@ $< $(CFLAGS)

trace: trace.o 
	$(CC) $(CFLAGS) -o $@ $^

enforce: enforce.o
	$(CC) $(CFLAGS) -o $@ $^
