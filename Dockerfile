FROM denoland/deno:alpine-1.40.0
RUN apk add --no-cache git openssh-client
WORKDIR /app
