import { AiAnalysisInfo, AsnIntelligence, AssetInfo, SecurityControlsInfo, IotDeviceInfo, VulnerabilityInfo } from '../types';

export interface AiAnalysisPayload {
  target: string;
  asnInfo: AsnIntelligence;
  assets: AssetInfo[];
  securityControls: SecurityControlsInfo;
  iotDevices: IotDeviceInfo[];
  vulnerabilities: VulnerabilityInfo[];
}

/**
 * Requests an evidence-bounded Gemini executive summary from backend server via POST /api/ai-analysis.
 */
export async function requestAiAnalysis(payload: AiAnalysisPayload, signal?: AbortSignal): Promise<AiAnalysisInfo> {
  const missingKeyFallback: AiAnalysisInfo = {
    synopsis: 'Gemini API key is not configured.',
    perception: 'Gemini API key is not configured.',
    recommendations: [
      'Configure GEMINI_API_KEY in AI Studio Settings -> Secrets to enable AI analysis.',
      'Restrict administrative ports to authorized VPN management IPs.',
      'Enforce strong TLS ciphers on exposed HTTP/HTTPS services.',
      'Verify CVE associations against internal patch inventory.',
    ],
    confirmedData: [
      `Public Target IP: ${payload.target}`,
      `ASN: ${payload.asnInfo.asn}`,
      `ISP: ${payload.asnInfo.isp}`,
      `Country: ${payload.asnInfo.country}`,
    ],
    observedIntelligence: [
      `Shodan InternetDB recorded ports: ${payload.assets[0]?.ports?.join(', ') || 'None'}`,
      `Associated CVEs: ${payload.vulnerabilities.map((v) => v.id).join(', ') || 'None'}`,
    ],
    inferredData: [
      `Inferred BGP network prefix: ${payload.asnInfo.cidr}`,
      `Inferred edge WAF: ${payload.securityControls.wafVendor}`,
    ],
    unavailableData: [
      'Internal IP subnets and internal workstation assets',
      'Internal firewall vendor and rule sets',
      'Local wireless SSIDs and access points',
    ],
  };

  try {
    const response = await fetch('/api/ai-analysis', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });

    if (response.ok) {
      const data = await response.json();
      const resData = data.analysis || data;
      return {
        synopsis: resData.synopsis || missingKeyFallback.synopsis,
        perception: resData.perception || missingKeyFallback.perception,
        recommendations: Array.isArray(resData.recommendations) ? resData.recommendations : missingKeyFallback.recommendations,
        confirmedData: Array.isArray(resData.confirmedData) ? resData.confirmedData : missingKeyFallback.confirmedData,
        observedIntelligence: Array.isArray(resData.observedIntelligence) ? resData.observedIntelligence : missingKeyFallback.observedIntelligence,
        inferredData: Array.isArray(resData.inferredData) ? resData.inferredData : missingKeyFallback.inferredData,
        unavailableData: Array.isArray(resData.unavailableData) ? resData.unavailableData : missingKeyFallback.unavailableData,
      };
    }
  } catch (err) {
    console.warn('AI Analysis request failed or aborted:', err);
  }

  return missingKeyFallback;
}
