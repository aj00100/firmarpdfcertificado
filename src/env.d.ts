/// <reference types="astro/client" />

declare module 'pako' {
  export class Inflate {
    err: number;
    ended: boolean;
    onData: (chunk: Uint8Array) => void;
    push(data: Uint8Array, mode?: boolean | number): boolean;
  }
  const pako: { Inflate: typeof Inflate };
  export default pako;
}
