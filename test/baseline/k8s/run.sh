#!/bin/bash

kind create cluster --config=kind-config.yaml --name=baseline --wait=30s

echo -e '\n[*] Build benchmark-loop image'
docker build -f ../../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../../benchmark
kind load docker-image --name=baseline benchmark-loop:0.1.0
kubectl cluster-info --context kind-baseline > /dev/null

echo -e '\n[*] Run benchmark-loop pod baseline'
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml

kind delete cluster --name baseline
