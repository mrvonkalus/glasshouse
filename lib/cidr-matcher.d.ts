declare module 'cidr-matcher' {
  class Matcher {
    constructor(cidrs?: string[])
    addNetworkClass(cidr: string): void
    contains(ip: string): boolean
    containsAny(ips: string[]): boolean
  }
  export = Matcher
}
