#pragma once
// POSIX datagram receive ownership. Cancellation returns only after pending
// callbacks finish; destruction joins the worker before the socket can close.
#include <condition_variable>
#include <cstdint>
#include <utility>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>

namespace rex::network {
class AsyncUdpReceiver {
 public:
  using Completion = std::function<void(int, size_t, const uint8_t*, const sockaddr_in&)>;
  explicit AsyncUdpReceiver(int fd) : fd_(fd), worker_([this] { Run(); }) {}
  ~AsyncUdpReceiver() {
    { std::lock_guard lock(mutex_); stopping_ = true; }
    cv_.notify_all();
    worker_.join();
  }
  bool Submit(size_t capacity, int flags, Completion completion) {
    std::lock_guard lock(mutex_);
    if (stopping_ || pending_.size() >= 32 || capacity > 65536) return false;
    pending_.push_back({std::vector<uint8_t>(capacity), flags, std::move(completion)});
    cv_.notify_one();
    return true;
  }
  void Cancel() {
    std::lock_guard lock(mutex_);
    CancelLocked();
  }
 private:
  struct Receive { std::vector<uint8_t> data; int flags; Completion completion; };
  void CancelLocked() {
    for (auto& request : pending_) request.completion(ECANCELED, 0, nullptr, {});
    pending_.clear();
  }
  void Run() {
    std::unique_lock lock(mutex_);
    for (;;) {
      cv_.wait(lock, [this] { return stopping_ || !pending_.empty(); });
      if (stopping_) { CancelLocked(); return; }
      lock.unlock();
      pollfd descriptor{fd_, POLLIN, 0};
      int ready = poll(&descriptor, 1, 50);
      int poll_error = errno;
      lock.lock();
      if (stopping_) { CancelLocked(); return; }
      if (pending_.empty() || ready == 0 || (ready < 0 && poll_error == EINTR)) continue;
      auto& request = pending_.front();
      sockaddr_in source{};

      int error = ready < 0 ? poll_error : 0;
      ssize_t received = -1;
      if (!error) {
        iovec buffer{request.data.data(), request.data.size()};
        msghdr message{};
        message.msg_name = &source;
        message.msg_namelen = sizeof(source);
        message.msg_iov = &buffer;
        message.msg_iovlen = 1;
        received = recvmsg(fd_, &message, request.flags | MSG_DONTWAIT);
        if (received < 0) error = errno;
        else if (message.msg_flags & MSG_TRUNC) error = EMSGSIZE;
      }
      if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) continue;
      // Completion cannot re-enter this queue. Holding the lock guarantees that
      // Cancel() cannot return while a callback still writes guest memory.
      request.completion(error, received < 0 ? 0 : size_t(received), request.data.data(), source);
      pending_.pop_front();
    }
  }
  int fd_;
  std::mutex mutex_;
  std::condition_variable cv_;
  std::deque<Receive> pending_;
  bool stopping_ = false;
  std::thread worker_;
};
}
