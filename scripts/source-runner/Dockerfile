ARG BASE_IMAGE=python:3.12-slim@sha256:1aaa65a85fda306ffb8b910824d4e93bdce61e212c7e87168123ea3073b41a1a
FROM ${BASE_IMAGE}
COPY requirements.txt /runner-requirements.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: -r /runner-requirements.txt
USER 65534:65534
