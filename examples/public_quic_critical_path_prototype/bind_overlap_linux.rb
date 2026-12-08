# PROTOTYPE (#180): UDP bind overlap with Runewarp bind flags, run on Linux with
#   docker run --rm -i ruby:3.3-alpine ruby - < bind_overlap_linux.rb
require "socket"
port = 40443
def bind(addr, reuse)
  fam = addr.include?(":") ? Socket::AF_INET6 : Socket::AF_INET
  s = Socket.new(fam, Socket::SOCK_DGRAM, 0)
  s.setsockopt(Socket::IPPROTO_IPV6, Socket::IPV6_V6ONLY, 1) if fam == Socket::AF_INET6
  s.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, 1) if reuse
  s.bind(Addrinfo.udp(addr, $port))
  s
rescue => e
  e
end
[["0.0.0.0","127.0.0.1",false],["127.0.0.1","0.0.0.0",false],["0.0.0.0","0.0.0.0",false],["::","0.0.0.0",false],["0.0.0.0","127.0.0.1",true]].each_with_index do |(a,b,r),i|
  $port = port + i
  x = bind(a, r); y = bind(b, r)
  out = if x.is_a?(Exception) then "first failed: #{x.class}" elsif y.is_a?(Exception) then "second failed: #{y.class}" else "both bound" end
  if !x.is_a?(Exception) && !y.is_a?(Exception) && a != "::"
    UDPSocket.new.send("x", 0, "127.0.0.1", $port)
    ra = (x.recv_nonblock(4) rescue nil) ; sleep 0.1; ra ||= (x.recv_nonblock(4) rescue nil); rb = (y.recv_nonblock(4) rescue nil)
    out += "; datagram to 127.0.0.1 reached first=#{!ra.nil?} second=#{!rb.nil?}"
  end
  puts "#{a} then #{b} reuseaddr=#{r}: #{out}"
end
