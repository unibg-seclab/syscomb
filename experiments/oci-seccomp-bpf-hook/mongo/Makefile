.PHONY: all start stop clean bench

CONTAINER_NAME=mongo-syscalls
MONGO_URI=mongodb://root:example@localhost:27017/mydb?authSource=admin

all:
	start bench stop clean

start:
	sudo podman run --annotation io.containers.trace-syscall=of:$(shell pwd)/oci-seccomp-bpf-hook-mongo-trace.json --name mongo-syscalls -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=example -d -p 27017:27017 -v ./init-mongo.js:/docker-entrypoint-initdb.d/init-mongo.js:ro  docker.io/library/mongo
stop:
	sudo podman container stop mongo-syscalls

clean:
	sudo podman container prune -f
	sudo podman image rm -a

bench:
	sudo podman cp ./queries.js "$(CONTAINER_NAME):/queries.js"
	sudo podman exec -it "$(CONTAINER_NAME)" mongosh "$(MONGO_URI)" /queries.js
