CC = gcc
CFLAGS = -O3

%.o: %.c
	$(CC) -c -o $@ $< $(CFLAGS)

trace: trace.o 
	$(CC) $(CFLAGS) -o $@ $^

enforce: enforce.o
	$(CC) $(CFLAGS) -o $@ $^
