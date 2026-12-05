// Loads hsrtt.bpf.o, attaches both programs to one interface with TC and prints one JSON line per handshake.
//   hsrtt_loader <object file> <interface> <seconds>
// It detaches and removes the clsact qdisc it created before it exits.
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

struct event {
    unsigned int client;
    unsigned short cport;
    unsigned short sport;
    unsigned long long rtt_ns;
};

static volatile sig_atomic_t stop;
static void on_signal(int sig) { (void)sig; stop = 1; }

static int on_event(void *ctx, void *data, size_t size) {
    (void)ctx;
    if (size < sizeof(struct event))
        return 0;
    const struct event *e = data;
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &e->client, ip, sizeof ip);
    printf("{\"client\":\"%s\",\"cport\":%u,\"sport\":%u,\"rtt_us\":%llu}\n", ip, e->cport, e->sport, e->rtt_ns / 1000);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <object> <interface> <seconds>\n", argv[0]);
        return 2;
    }
    int ifindex = (int)if_nametoindex(argv[2]);
    if (!ifindex) { perror("if_nametoindex"); return 2; }
    int seconds = atoi(argv[3]);

    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || bpf_object__load(obj)) { fprintf(stderr, "load failed\n"); return 1; }
    struct bpf_program *eg = bpf_object__find_program_by_name(obj, "hs_egress");
    struct bpf_program *in = bpf_object__find_program_by_name(obj, "hs_ingress");
    if (!eg || !in) { fprintf(stderr, "program missing\n"); return 1; }

    DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS);
    int err = bpf_tc_hook_create(&hook);
    int created = !err;
    if (err && err != -17) { fprintf(stderr, "clsact create failed: %d\n", err); return 1; }

    DECLARE_LIBBPF_OPTS(bpf_tc_opts, opt_eg, .prog_fd = bpf_program__fd(eg));
    DECLARE_LIBBPF_OPTS(bpf_tc_opts, opt_in, .prog_fd = bpf_program__fd(in));
    hook.attach_point = BPF_TC_EGRESS;
    if (bpf_tc_attach(&hook, &opt_eg)) { fprintf(stderr, "egress attach failed\n"); return 1; }
    hook.attach_point = BPF_TC_INGRESS;
    if (bpf_tc_attach(&hook, &opt_in)) { fprintf(stderr, "ingress attach failed\n"); return 1; }

    struct ring_buffer *rb = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "events"), on_event, NULL, NULL);
    if (!rb) { fprintf(stderr, "ring buffer failed\n"); return 1; }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    fprintf(stderr, "attached to %s\n", argv[2]);
    fflush(stderr);
    time_t until = time(NULL) + seconds;
    while (!stop && time(NULL) < until)
        ring_buffer__poll(rb, 100);

    hook.attach_point = BPF_TC_INGRESS;
    opt_in.flags = opt_in.prog_fd = opt_in.prog_id = 0;
    bpf_tc_detach(&hook, &opt_in);
    hook.attach_point = BPF_TC_EGRESS;
    opt_eg.flags = opt_eg.prog_fd = opt_eg.prog_id = 0;
    bpf_tc_detach(&hook, &opt_eg);
    if (created) {
        hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;
        bpf_tc_hook_destroy(&hook);
    }
    ring_buffer__free(rb);
    bpf_object__close(obj);
    return 0;
}
