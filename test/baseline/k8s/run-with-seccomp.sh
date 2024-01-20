#!/bin/bash

kind create cluster --config=kind-config.yaml --name=baseline --wait=30s

echo -e '\n[*] Build benchmark-loop image'
docker build -f ../../../benchmark/Dockerfile.loop -t benchmark-loop:0.1.0 ../../../benchmark
kind load docker-image --name=baseline benchmark-loop:0.1.0
kubectl cluster-info --context kind-basleine > /dev/null

echo -e '\n[*] Install seccomp profile operator'
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.13.2/cert-manager.yaml
kubectl --namespace cert-manager wait --for condition=ready pod -l app.kubernetes.io/instance=cert-manager
kubectl apply -f https://raw.githubusercontent.com/kubernetes-sigs/security-profiles-operator/main/deploy/operator.yaml
kubectl --namespace=security-profiles-operator rollout status --timeout=30s deployment/security-profiles-operator

echo -e '\n[*] Run benchmark-loop pod w/ seccomp profile'
kubectl create namespace gadget
kubectl apply -f ../../../benchmark/benchmark-seccompprofile.yaml
kubectl apply -f ../../../benchmark/confined-benchmark-loop.yaml
echo -e 'Waiting for pod deployment...'
kubectl wait --for=condition=ready --timeout=30s pods/benchmark-loop
echo -e 'Waiting for benchmark execution...'
sleep 2
kubectl logs --tail=2 benchmark-loop
kubectl delete -f ../../../benchmark/confined-benchmark-loop.yaml

# echo -e '\n[*] Uninstall seccomp profile operator'
# kubectl delete -f https://raw.githubusercontent.com/kubernetes-sigs/security-profiles-operator/main/deploy/operator.yaml
# kubectl delete -f https://github.com/cert-manager/cert-manager/releases/download/v1.13.2/cert-manager.yaml

kind delete cluster --name baseline
