#!/bin/bash

kind create cluster --config=kind-config.yaml --name=tetra --wait=30s

echo -e '\n[*] Build benchmark image'
docker build -f ../../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../../benchmark
kind load docker-image --name=tetra benchmark-loop:0.1.0
kubectl cluster-info --context kind-tetra > /dev/null

echo -e '\n[*] Run benchmark pod w/o tetragon'
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml

echo -e '\n[*] Run benchmark job w/ tetragon enforcement'
helm repo add cilium https://helm.cilium.io
helm repo update
# EXTRA_HELM_FLAGS=(--set tetragon.hostProcPath=/procHost --set tetragon.exportAllowList="{\"event_set\":[\"PROCESS_KPROBE\", \"PROCESS_UPROBE\", \"PROCESS_TRACEPOINT\"]}")
EXTRA_HELM_FLAGS=(--set tetragon.hostProcPath=/procHost)
helm install ${EXTRA_HELM_FLAGS[@]} tetragon cilium/tetragon -n kube-system
echo -e 'Waiting for the deployment of tetragon...'
kubectl rollout status -n kube-system ds/tetragon
kubectl apply -f pod-syscalls-tracepoint-enforcement.yaml
echo -e 'Waiting 30s for tracing policy to take effect...'
sleep 30
kubectl apply -f ../../../benchmark/unconfined-benchmark-loop.yaml
echo -e 'Waiting for pod depolyment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark...'
sleep 10
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/unconfined-benchmark-loop.yaml
helm uninstall tetragon -n kube-system

kind delete cluster --name tetra
