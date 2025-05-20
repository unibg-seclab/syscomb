$(call allow-override,CC,$(CROSS_COMPILE)cc)

APPS = benchmark benchmark-loop

.PHONY: all
all: $(APPS)

.PHONY: clean
clean:
	rm $(APPS)

.PHONY: benchmark
benchmark: benchmark.c Dockerfile
	@echo "[*] Build binary"
	$(CC) $< -Wall -g -o $@
	@echo "\n[*] Build container image"
	docker build -f Dockerfile -t $@:0.1.0 .

.PHONY: benchmark-loop
benchmark-loop: benchmark-loop.c Dockerfile.loop
	@echo "[*] Build binary"
	$(CC) $< -Wall -g -o $@
	@echo "\n[*] Build container image"
	docker build -f Dockerfile.loop -t $@:0.1.0 .

.PHONY: benchmark-uprobe
benchmark-uprobe: benchmark-uprobe.c
	@echo "[*] Build binary"
	$(CC) $< -Wall -g -o $@

