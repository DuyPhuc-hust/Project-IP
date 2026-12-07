# Bộ công cụ tấn công/kiểm thử (chỉ dùng trong mạng lab cô lập)
FROM debian:bookworm-slim
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      hydra nmap curl tzdata apache2-utils openssh-client sshpass netcat-openbsd iputils-ping procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp
ENV TZ=Asia/Ho_Chi_Minh
