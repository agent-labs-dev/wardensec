// The two pinned images of the vendor build, apart from build.ts so a step that needs them does not load the build.
export const BUILDKIT_IMAGE =
  "docker.io/moby/buildkit:v0.29.0@sha256:0039c1d47e8748b5afea56f4e85f14febaf34452bd99d9552d2daa82262b5cc5";
export const EMULATOR_IMAGE =
  "docker.io/tonistiigi/binfmt:qemu-v9.2.2-52@sha256:1b804311fe87047a4c96d38b4b3ef6f62fca8cd125265917a9e3dc3c996c39e6";
