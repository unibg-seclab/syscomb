#!/bin/bash

CONTAINER_NAME="mongo-syscalls"
MONGO_URI="mongodb://root:example@localhost:27017/mydb?authSource=admin"

sudo podman cp ./queries.js "$CONTAINER_NAME:/queries.js"

sudo podman exec -it "$CONTAINER_NAME" mongosh "$MONGO_URI" /queries.js

