// Pure-logic test for the queue-pair command fields: synthetic devx inputs, no device. Each field is
// written at its mlx5_ifc.h bit position with its neighbours set, so a wrong offset or mask reads
// a neighbour's bits.

#include <datacrumbs/utils/client/doca/qp_cmd.h>

#include <cstdio>
#include <cstring>

namespace q = datacrumbs::utils::doca_qp;

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  }
}

constexpr std::size_t kLen = 0x18 + 0x100 + 0x10;

void put16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v);
}

void put32(uint8_t* p, uint32_t v) {
  for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (24 - 8 * i));
}

void put64(uint8_t* p, uint64_t v) {
  put32(p, static_cast<uint32_t>(v >> 32));
  put32(p + 4, static_cast<uint32_t>(v));
}

/// A command buffer with every byte set, so an unmasked read picks up the neighbours.
void filled(uint8_t* cmd, q::QpCmd op) {
  std::memset(cmd, 0xff, kLen);
  put16(cmd, static_cast<uint16_t>(op));
}

void rtr_reads_the_peer_and_the_rnr_timer() {
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kInit2Rtr);
  put32(cmd + 0x08, 0xab000123);          // reserved byte above the 24-bit qpn
  put32(cmd + 0x18 + 0x14, 0x07000456);   // log_page_size above remote_qpn
  cmd[0x18 + 0x70] = 0x3f;                // log_ack_req_freq 3, reserved below
  cmd[0x18 + 0x94] = 0xe0 | 12;           // reserved above min_rnr_nak 12
  q::Rtr r{};
  check(q::parse_rtr(cmd, kLen, &r), "an INIT2RTR parses");
  check(r.qpn == 0x123, "rtr qpn");
  check(r.dest_qp == 0x456, "rtr dest qp");
  check(r.log_ack_req_freq == 3, "rtr ack request frequency");
  check(r.min_rnr_timer == 12, "rtr min rnr timer");
}

void rts_reads_the_retry_budget() {
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kRtr2Rts);
  put32(cmd + 0x08, 0xff000321);
  cmd[0x18 + 0x18 + 0x08] = static_cast<uint8_t>(14 << 3) | 0x7;  // ack_timeout 14, reserved
  cmd[0x18 + 0x71] = 0xf8 | 6;  // log_sra_max and reserved above retry_count 6
  cmd[0x18 + 0x72] = static_cast<uint8_t>(7 << 5) | 0x1f;  // rnr_retry 7, fre and cur below
  q::Rts r{};
  check(q::parse_rts(cmd, kLen, &r), "an RTR2RTS parses");
  check(r.qpn == 0x321, "rts qpn");
  check(r.ack_timeout == 14, "rts ack timeout");
  check(r.retry_count == 6, "rts retry count");
  check(r.rnr_retry == 7, "rts rnr retry");
}

void each_parser_takes_only_its_own_command() {
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kRtr2Rts);
  q::Rtr a{};
  check(!q::parse_rtr(cmd, kLen, &a), "an RTR2RTS is not an INIT2RTR");
  filled(cmd, q::QpCmd::kInit2Rtr);
  q::Rts b{};
  check(!q::parse_rts(cmd, kLen, &b), "an INIT2RTR is not an RTR2RTS");
  check(!q::parse_rtr(cmd, 0x18 + 0x94, &a), "a command too short for the timer is refused");
}

void create_names_the_doorbell_record() {
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kCreate);
  cmd[0x18 + 0x09] = static_cast<uint8_t>(0x80 | (5 << 3) | 0x2);  // log_rq_size 5
  put32(cmd + 0x18 + 0xe4, 17);
  put64(cmd + 0x18 + 0xa0, 0x2040);
  cmd[0x18 + 0xac] = 0xf8;  // rq_type 0: a regular receive queue
  cmd[0x18 + 0xd0] = 0x10;
  q::Dbr d{};
  check(q::parse_dbr(cmd, kLen, &d), "a CREATE_QP with a umem doorbell parses");
  check(d.umem_id == 17, "dbr umem id");
  check(d.offset == 0x2040, "dbr offset");
  check(d.has_rq, "a regular queue with entries has a receive queue");

  cmd[0x18 + 0xac] = 0xf8 | 1;  // a shared receive queue
  check(q::parse_dbr(cmd, kLen, &d) && !d.has_rq, "an srq-backed qp has no receive queue");
  cmd[0x18 + 0xac] = 0xf8;
  cmd[0x18 + 0x09] = 0x80 | 0x2;  // log_rq_size 0
  check(q::parse_dbr(cmd, kLen, &d) && !d.has_rq, "a zero-size receive queue is none");

  cmd[0x18 + 0xd0] = 0xef;  // every bit but dbr_umem_valid
  check(!q::parse_dbr(cmd, kLen, &d), "a doorbell outside a umem is not located");
}

void rmp_names_its_doorbell_record() {
  // DOCA's shared receive queue, as a BlueField-3 run sent it: the work queue context starts at
  // 0x50, every bit but the fields read here set.
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kCreateRmp);
  put64(cmd + 0x50 + 0x10, 0x10000);
  cmd[0x50 + 0x24] = 0xc0 | 0x3f;  // dbr_umem_valid, wq_umem_valid, then other fields
  put32(cmd + 0x50 + 0x28, 3);
  q::Dbr d{};
  check(q::parse_rmp(cmd, kLen, &d), "a CREATE_RMP with a umem doorbell parses");
  check(d.umem_id == 3 && d.offset == 0x10000 && d.has_rq, "rmp doorbell");
  cmd[0x50 + 0x24] = 0x7f;
  check(!q::parse_rmp(cmd, kLen, &d), "an rmp doorbell outside a umem is not located");
  filled(cmd, q::QpCmd::kCreate);
  check(!q::parse_rmp(cmd, kLen, &d), "a CREATE_QP is not a CREATE_RMP");
}

void a_qp_on_a_shared_queue_names_it() {
  uint8_t cmd[kLen];
  filled(cmd, q::QpCmd::kCreate);
  cmd[0x18 + 0xac] = 0xf8 | 1;  // rq_type 1, then the shared queue's 24-bit number
  cmd[0x18 + 0xad] = 0x00;
  cmd[0x18 + 0xae] = 0x07;
  cmd[0x18 + 0xaf] = 0xae;
  uint32_t srq = 0;
  check(q::shared_rq(cmd, kLen, &srq) && srq == 0x7ae, "qp's shared receive queue");
  cmd[0x18 + 0xac] = 0xf8;
  check(!q::shared_rq(cmd, kLen, &srq), "a qp with its own receive queue shares none");
}

void receive_posts_count_across_the_wrap() {
  check(q::rq_posted(10, 13) == 3, "three posts");
  check(q::rq_posted(0xfffe, 0x0001) == 3, "the 16-bit counter wraps");
  check(q::rq_posted(7, 7) == 0, "no post");
}

}  // namespace

int main() {
  rtr_reads_the_peer_and_the_rnr_timer();
  rts_reads_the_retry_budget();
  each_parser_takes_only_its_own_command();
  create_names_the_doorbell_record();
  rmp_names_its_doorbell_record();
  a_qp_on_a_shared_queue_names_it();
  receive_posts_count_across_the_wrap();
  if (g_failures == 0) std::printf("qp_cmd: all passed\n");
  return g_failures == 0 ? 0 : 1;
}
