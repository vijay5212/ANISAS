export interface ShodanInternetDbData {
  ip: string;
  ports: number[];
  cpes: string[];
  hostnames: string[];
  tags: string[];
  vulns: string[];
  source: string;
}

/**
 * Queries the free Shodan InternetDB API endpoint for a given public IP.
 * Data is explicitly labelled as previously observed external intelligence.
 */
export async function fetchShodanInternetDb(ip: string, signal?: AbortSignal): Promise<ShodanInternetDbData> {
  const defaultData: ShodanInternetDbData = {
    ip,
    ports: [],
    cpes: [],
    hostnames: [],
    tags: [],
    vulns: [],
    source: 'Shodan InternetDB (Previously Observed External Intelligence)',
  };

  if (!ip || typeof ip !== 'string') return defaultData;

  try {
    const response = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip.trim())}`, { signal });
    if (!response.ok) {
      return defaultData;
    }
    const data = await response.json();
    return {
      ip: data.ip || ip,
      ports: Array.isArray(data.ports) ? data.ports : [],
      cpes: Array.isArray(data.cpes) ? data.cpes : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames : [],
      tags: Array.isArray(data.tags) ? data.tags : [],
      vulns: Array.isArray(data.vulns) ? data.vulns : [],
      source: 'Shodan InternetDB (Previously Observed External Intelligence)',
    };
  } catch (err) {
    console.warn('Shodan InternetDB lookup failed or timed out:', err);
    return defaultData;
  }
}
