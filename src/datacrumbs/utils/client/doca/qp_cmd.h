#ifndef DATACRUMBS_UTILS_CLIENT_DOCA_QP_CMD_H
#define DATACRUMBS_UTILS_CLIENT_DOCA_QP_CMD_H

#include <cstddef>
#include <cstdint>

/// The queue-pair fields the engine module reads from devx commands, with no device and no globals
/// so they can be driven from a test. Layouts are mlx5_ifc.h (rdma-core): every QP command's input
/// has the QP number at 0x08 and the QP context at 0x18.
namespace datacrumbs::utils::doca_qp {

enum class QpCmd : uint16_t {
  kCreate = 0x0500,
  kInit2Rtr = 0x0503,
  kRtr2Rts = 0x0504,
  kCreateRmp = 0x090c,
};

constexpr std::size_t kQpnOffset = 0x08;
constexpr std::size_t kQpc = 0x18;
constexpr std::size_t kRemoteQpnOffset = kQpc + 0x14;
// High nibble. A send completion is written when its acknowledgement returns, so a coarse ack
// frequency moves send completions later than the receive they answer.
constexpr std::size_t kAckReqFreqOffset = kQpc + 0x70;
constexpr std::size_t kRetryCountOffset = kQpc + 0x71;  // low 3 bits
constexpr std::size_t kRnrRetryOffset = kQpc + 0x72;    // high 3 bits
constexpr std::size_t kMinRnrNakOffset = kQpc + 0x94;   // low 5 bits
// The primary address path starts at 0x18 of the context; its ack_timeout is the top 5 bits of
// its byte 8.
constexpr std::size_t kAckTimeoutOffset = kQpc + 0x18 + 0x08;
constexpr std::size_t kLogRqOffset = kQpc + 0x09;   // log_rq_size bits 3-6, log_rq_stride 0-2
constexpr std::size_t kDbrUmemIdOffset = kQpc + 0xe4;
constexpr std::size_t kDbrAddrOffset = kQpc + 0xa0;
constexpr std::size_t kRqTypeOffset = kQpc + 0xac;  // low 3 bits; 0 is a regular receive queue
constexpr std::size_t kDbrUmemValidOffset = kQpc + 0xd0;
constexpr uint8_t kDbrUmemValidBit = 0x10;

inline uint16_t be16(const uint8_t* p) {
  return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

inline uint32_t be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}

inline uint64_t be64(const uint8_t* p) {
  return (static_cast<uint64_t>(be32(p)) << 32) | be32(p + 4);
}

inline bool is(const uint8_t* cmd, std::size_t len, QpCmd op) {
  return len >= 2 && be16(cmd) == static_cast<uint16_t>(op);
}

/// INIT2RTR: the peer, and the receiver's RNR timer, the IB code of the wait it asks a sender to
/// take after a receive-buffer miss (0 is 655.36 ms, 1 to 31 run 0.01 to 491.52 ms).
struct Rtr {
  uint32_t qpn;
  uint32_t dest_qp;
  unsigned log_ack_req_freq;
  unsigned min_rnr_timer;
};

inline bool parse_rtr(const uint8_t* cmd, std::size_t len, Rtr* out) {
  if (len <= kMinRnrNakOffset || !is(cmd, len, QpCmd::kInit2Rtr)) return false;
  *out = Rtr{be32(cmd + kQpnOffset) & 0xffffffu, be32(cmd + kRemoteQpnOffset) & 0xffffffu,
             static_cast<unsigned>(cmd[kAckReqFreqOffset] >> 4),
             static_cast<unsigned>(cmd[kMinRnrNakOffset] & 0x1f)};
  return true;
}

/// RTR2RTS: the requester's retry budget. ack_timeout is the exponent of 4.096 us after which an
/// unacknowledged request is sent again; 7 is the "retry forever" code for both retry counts.
struct Rts {
  uint32_t qpn;
  unsigned ack_timeout;
  unsigned retry_count;
  unsigned rnr_retry;
};

inline bool parse_rts(const uint8_t* cmd, std::size_t len, Rts* out) {
  if (len <= kRnrRetryOffset || !is(cmd, len, QpCmd::kRtr2Rts)) return false;
  *out = Rts{be32(cmd + kQpnOffset) & 0xffffffu, static_cast<unsigned>(cmd[kAckTimeoutOffset] >> 3),
             static_cast<unsigned>(cmd[kRetryCountOffset] & 0x7),
             static_cast<unsigned>(cmd[kRnrRetryOffset] >> 5)};
  return true;
}

/// CREATE_QP: where the doorbell record lives, when the command names a registered buffer for it,
/// and whether the QP has a receive queue of its own to post to.
struct Dbr {
  uint32_t umem_id;
  uint64_t offset;
  bool has_rq;
};

inline bool parse_dbr(const uint8_t* cmd, std::size_t len, Dbr* out) {
  if (len <= kDbrUmemValidOffset || !is(cmd, len, QpCmd::kCreate)) return false;
  if ((cmd[kDbrUmemValidOffset] & kDbrUmemValidBit) == 0) return false;
  const bool regular = (cmd[kRqTypeOffset] & 0x7) == 0;
  const unsigned log_rq = (cmd[kLogRqOffset] >> 3) & 0xf;
  *out = Dbr{be32(cmd + kDbrUmemIdOffset), be64(cmd + kDbrAddrOffset), regular && log_rq > 0};
  return true;
}

/// CREATE_QP: the shared receive queue (an RMP, for DOCA) the QP takes its receive entries from,
/// when it has no receive queue of its own.
inline bool shared_rq(const uint8_t* cmd, std::size_t len, uint32_t* srq) {
  if (len <= kRqTypeOffset + 3 || !is(cmd, len, QpCmd::kCreate)) return false;
  if ((cmd[kRqTypeOffset] & 0x7) != 1) return false;
  *srq = be32(cmd + kRqTypeOffset) & 0xffffffu;
  return true;
}

// CREATE_RMP input: the RMP context at 0x20 and its work queue context at 0x30 of that. The work
// queue names its doorbell record by umem id and offset, as rdma-core's mlx5_ifc.h lays it out.
constexpr std::size_t kRmpWq = 0x20 + 0x30;
constexpr std::size_t kWqDbrAddrOffset = kRmpWq + 0x10;
constexpr std::size_t kWqUmemValidOffset = kRmpWq + 0x24;
constexpr uint8_t kWqDbrUmemValidBit = 0x80;
constexpr std::size_t kWqDbrUmemIdOffset = kRmpWq + 0x28;

inline bool parse_rmp(const uint8_t* cmd, std::size_t len, Dbr* out) {
  if (len <= kWqDbrUmemIdOffset + 3 || !is(cmd, len, QpCmd::kCreateRmp)) return false;
  if ((cmd[kWqUmemValidOffset] & kWqDbrUmemValidBit) == 0) return false;
  *out = Dbr{be32(cmd + kWqDbrUmemIdOffset), be64(cmd + kWqDbrAddrOffset), true};
  return true;
}

/// The doorbell record's first dword is the receive counter: software writes the low 16 bits of
/// its producer index there after it fills each receive entry. Returns how many receive entries
/// were posted between two reads, the first of which is entry @p before.
inline uint16_t rq_posted(uint32_t before, uint32_t after) {
  return static_cast<uint16_t>(after - before);
}

}  // namespace datacrumbs::utils::doca_qp

#endif  // DATACRUMBS_UTILS_CLIENT_DOCA_QP_CMD_H
