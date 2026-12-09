#pragma once
#include <rex/system/xobject.h>
#include <array>
#include <map>
#include <mutex>
namespace rex::kernel::xam { void FillSessionHostAddress(void* address); }
namespace rex::system {
// Guest ABI follows XSESSION_INFO (60 bytes) and XSESSION_LOCAL_DETAILS (128).
class XSession final : public XObject {
 public:
  static constexpr Type kObjectType = Type::Session;
  explicit XSession(KernelState* state) : XObject(state, kObjectType) {}
  bool Initialize() { return CreateNative(sizeof(X_DISPATCH_HEADER)) != nullptr; }
  uint32_t Dispatch(uint32_t message, const uint8_t* arguments);
 private:
  struct Member { uint64_t xuid; uint32_t index; uint32_t flags; };
  std::mutex mutex_;
  bool created_ = false;
  uint32_t state_ = 0, flags_ = 0, public_ = 0, private_ = 0, host_ = ~0u;
  uint64_t nonce_ = 0;
  std::array<uint8_t, 60> info_{};
  std::map<uint64_t, Member> members_;
};
}
