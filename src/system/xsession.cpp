#include <rex/system/xsession.h>
#include <rex/system/kernel_state.h>
#include <rex/system/xam/user_profile.h>
#include <rex/logging.h>
#include <algorithm>
#include <cstring>
#include <random>
namespace rex::system {
uint32_t XSession::Dispatch(uint32_t message, const uint8_t* a) {
  std::lock_guard lock(mutex_);
  auto get = [&](size_t n) { return rex::memory::load_and_swap<uint32_t>(a+n); };
  auto ptr = [&](uint32_t v) { return memory()->TranslateVirtual(v); };
  auto put = [&](uint8_t* p, uint32_t v) { rex::memory::store_and_swap<uint32_t>(p,v); };
  if (message == 0xB0010) {
    if (created_ || get(16) != 0 || !get(20) || !get(24) || get(8)>32 || get(12)>32 || get(8)+get(12)>32) return 87;
    flags_=get(4); public_=get(8); private_=get(12);
    const bool host = (flags_ & 1) || !(flags_ & 0x20);
    if (host) {
      std::random_device random;
      for (auto& byte : info_) byte=static_cast<uint8_t>(random());
      info_[0]=(flags_ & 0xE) ? 0xAE : 0;
      rex::kernel::xam::FillSessionHostAddress(info_.data()+8);
      nonce_=(uint64_t(random())<<32)|random();
      rex::memory::store_and_swap<uint64_t>(ptr(get(24)),nonce_);
      std::memcpy(ptr(get(20)),info_.data(),info_.size());
      host_=get(16);
    } else {
      std::memcpy(info_.data(),ptr(get(20)),info_.size());
      if (std::all_of(info_.begin(),info_.begin()+8,[](uint8_t b){return b==0;})) return 87;
      nonce_=rex::memory::load_and_swap<uint64_t>(ptr(get(24)));
    }
    created_=true; state_=0;
    REXKRNL_INFO("[session] created handle={} host={} flags={:#x} slots={}/{}",handle(),host,flags_,public_,private_);
    return 0;
  }
  if (!created_ || state_==4) return 6;
  switch(message) {
    case 0xB0011: state_=4; members_.clear(); return 0;
    case 0xB0012:
    case 0xB0013: {
      auto count=get(4), xuids=get(8), indices=get(12), slots=get(16);
      if (count>32 || (!xuids && !indices) || (message==0xB0012 && !slots)) return 87;
      auto next=members_;
      for(uint32_t i=0;i<count;++i) {
        uint32_t index=indices ? rex::memory::load_and_swap<uint32_t>(ptr(indices)+4*i) : ~0u;
        if (!xuids && index!=0) return 87;
        uint64_t xuid=xuids ? rex::memory::load_and_swap<uint64_t>(ptr(xuids)+8*i) : kernel_state()->user_profile()->xuid();
        if (!xuid) return 87;
        if(message==0xB0013) next.erase(xuid);
        else {
          if(next.contains(xuid)) continue;
          uint32_t used_private=0;
          for(auto& [id,m]:next) used_private+=m.flags&1;
          bool private_slot=rex::memory::load_and_swap<uint32_t>(ptr(slots)+4*i) && used_private<private_;
          next[xuid]={xuid,index,private_slot ? 1u : 0u};
        }
      }
      uint32_t private_count=0;
      for(auto& [id,m]:next) private_count+=m.flags&1;
      if(private_count>private_ || next.size()-private_count>public_) return 8;
      members_=std::move(next);
      REXKRNL_INFO("[session] members handle={} count={}",handle(),members_.size());
      return 0;
    }
    case 0xB0014: if(state_!=0) return 87; state_=2; return 0;
    case 0xB0015: if(state_!=2) return 87; state_=3; return 0;
    case 0xB0018: {
      uint32_t private_count=0;
      for(auto& [id,m]:members_) private_count+=m.flags&1;
      if(get(8)>32 || get(12)>32 || get(8)+get(12)>32 || get(12)<private_count || get(8)<members_.size()-private_count) return 87;
      flags_=get(4); public_=get(8); private_=get(12); return 0;
    }
    case 0xB001D: {
      // The wrapper supplies buffer size by value, followed by the output pointer.
      uint32_t required=128+16*static_cast<uint32_t>(members_.size());
      if(!get(8) || get(4)<required) return 122;
      auto out=ptr(get(8)); std::memset(out,0,required);
      uint32_t private_count=0;
      for(auto& [id,m]:members_) private_count+=m.flags&1;
      put(out,host_); put(out+4,kernel_state()->GetUserContext(0,0x800A).value_or(0));
      put(out+8,kernel_state()->GetUserContext(0,0x800B).value_or(0));
      put(out+12,flags_); put(out+16,public_); put(out+20,private_);
      put(out+24,public_-static_cast<uint32_t>(members_.size())+private_count); put(out+28,private_-private_count);
      put(out+32,members_.size()); put(out+36,members_.size()); put(out+40,state_);
      rex::memory::store_and_swap<uint64_t>(out+48,nonce_);
      std::memcpy(out+56,info_.data(),60);
      put(out+124,members_.empty()?0:get(8)+128);
      size_t offset=128;
      for(auto& [id,m]:members_) {
        rex::memory::store_and_swap<uint64_t>(out+offset,m.xuid);
        put(out+offset+8,m.index); put(out+offset+12,m.flags); offset+=16;
      }
      return 0;
    }
    default: return 50;
  }
}
}
