Changed

- On single-member XDP links reporting at least 2.5 Gbps, honk can raise the single-frame output window from 256 to 384 or 448 bulk frames per owner while keeping half the capture budget available for the network stack. Startup logs show the effective window for each physical realm.
