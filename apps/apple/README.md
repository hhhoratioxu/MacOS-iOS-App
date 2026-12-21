# AetherRoute Apple targets

These sources define original iOS/iPadOS, macOS, and tvOS apps plus a packet-tunnel provider.

This Linux environment has no Xcode, no Apple SDK, and no signing identity, so no application target was compiled here. Create the Xcode targets on a Mac from these sources; do not treat the presence of source files as a successful app build.

The UI does not report a running engine unless `EngineBridge` receives a successful start and bound listener addresses. The packet tunnel provider fails closed until the engine library is linked and packet relay is implemented.

Required later, on a Mac:

- Xcode and Apple SDKs
- Apple Developer signing
- Network Extension entitlement `packet-tunnel-provider`
- App Group if the app and extension share the profile
- A linked `libaether_ffi` built for the Apple target
