FROM eclipse-temurin:21-jdk-jammy@sha256:b2711c65970c1227197c29c46e669bfdbb137524e9da0e664703a140ec25a040

# Build context is the locally verified, unpacked stock Ghidra distribution.
COPY . /ghidra/
RUN test -f /ghidra/support/analyzeHeadless && test -f /ghidra/Ghidra/application.properties
LABEL org.rudrax.ghidra-worker="1"
