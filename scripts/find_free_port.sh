#!/bin/bash
# Print the first free TCP port at or above 8080.
PORT=8080
while ss -ltn 2>/dev/null | grep -q ":$PORT "; do
  PORT=$((PORT+1))
done
echo "$PORT"
