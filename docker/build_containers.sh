#!/bin/bash -ex

# Build core containers
VERSION=${VERSION:-4.8.1}
(cd nginx-ssl-frontend && docker build -t cccs/nginx-ssl-frontend .)

# Build default dev containers
(cd ../.. && docker build --no-cache -f assemblyline-base/docker/al_dev/Dockerfile -t cccs/assemblyline_dev:latest -t cccs/assemblyline_dev:$VERSION .)
(cd ../.. && docker build --no-cache -f assemblyline-base/docker/al_management/Dockerfile -t cccs/assemblyline_management:latest -t cccs/assemblyline_management:$VERSION .)
