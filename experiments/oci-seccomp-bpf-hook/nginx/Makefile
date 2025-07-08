.PHONY: all start stop clean bench

all:
	start bench stop clean

start:
	sudo podman run --annotation io.containers.trace-syscall=of:"$(shell pwd)/oci-seccomp-bpf-hook-nginx-trace.json" --name nginx-syscalls -v ./content:/usr/share/nginx/html:ro -d -p 8000:80 docker.io/library/nginx

stop:
	sudo podman container stop nginx-syscalls

clean:
	sudo podman container prune -f
	sudo podman image rm -a

bench:
	wrk -t12 -c400 -d30s "http://localhost:8000/index.html"
