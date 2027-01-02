Fixed

- On the TC datapath, the last ACK of a proxied TCP connection that the client closes first no longer leaves through the WAN. honk now keeps the flow's map entries until the closing timeout (#631).
