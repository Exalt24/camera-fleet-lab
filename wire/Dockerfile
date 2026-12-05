FROM ubuntu:24.04
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      clang llvm gcc libc6-dev libbpf-dev linux-libc-dev iproute2 curl python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /wire
COPY bpf/ bpf/
RUN clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c bpf/hsrtt.bpf.c -o bpf/hsrtt.bpf.o \
 && gcc -O2 -Wall bpf/hsrtt_loader.c -lbpf -o bpf/hsrtt_loader
COPY synprint.py probe_server.py lab.sh ./
RUN chmod +x lab.sh
ENTRYPOINT ["./lab.sh"]
