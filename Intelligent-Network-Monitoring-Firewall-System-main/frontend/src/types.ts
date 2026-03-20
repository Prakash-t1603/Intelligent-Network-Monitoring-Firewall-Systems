export interface Packet {
  direction: string;
  src: string;
  dst: string;
  host: string;
  app?: string;
  country?: string;
  city?: string;
  org?: string;
  port: number | string;
  size: number;
  alert?: string;
}

export interface Attack {
  lat: number;
  lon: number;
  severity: number;
  ip?: string;
  country?: string;
}