'use client';

import useSWR from 'swr';
import { apiRequest } from '@/lib/api';
import { useTenantId } from '@/components/layout/TenantProvider';

const eventNames: Record<number, string> = {
  1102: 'Audit log cleared',
  4624: 'Successful logon',
  4625: 'Failed logon',
  4672: 'Special privileges assigned to new logon',
  4688: 'Process created',
  4720: 'User account created',
};

type ReceiptStatus = {
  event_types?: {
    channel?: 'Security' | 'System' | 'Application';
    provider?: string;
    description?: string;
    event_id: number;
    count: number;
  }[];
  detection_pipeline?: 'not_connected' | 'queue_enabled';
  configured: boolean;
  events_received?: number;
  last_received_at?: string | null;
  source_epochs?: number;
};

export function WindowsSecurityStatus() {
  const tenantId = useTenantId();
  const { data, error, isLoading } = useSWR(
    tenantId ? ['windows-security:status', tenantId] : null,
    () => apiRequest<ReceiptStatus>('/api/v1/windows-security/status'),
    { refreshInterval: 30_000, revalidateOnFocus: false },
  );
  return (
    <section aria-label="Windows event receipts" className="rounded-lg border border-border p-4 space-y-2">
      <h2 className="font-semibold">Windows event receipts</h2>
      {(process.env.NEXT_PUBLIC_AISOC_WINDOWS_NO_LAKE === '1' ||
        process.env.NEXT_PUBLIC_AISOC_STAGING_NO_LAKE === '1') && (
        <p className="text-sm text-muted-foreground">
          The event lake is disabled. Counts show stored receipts. Search and the normalized event archive are unavailable.
        </p>
      )}
      {error ? <p role="status">Receipt status unavailable. Event volume is unknown.</p>
        : isLoading || !tenantId ? <p>Loading receipt status…</p>
        : !data?.configured ? <p>Windows receipt collection is not configured for this tenant.</p>
        : <>
          <p>{data.events_received} metadata records durably received; {data.source_epochs} source epochs.</p>
          <p>Last receipt: {data.last_received_at ? new Date(data.last_received_at).toLocaleString() : 'No events received'}</p>
          {data.event_types && data.event_types.length > 0 && (
            <table className="text-left text-sm">
              <caption className="text-left font-medium">Received Windows events by channel</caption>
              <thead>
                <tr><th scope="col" className="pr-4">Channel</th><th scope="col" className="pr-4">ID</th><th scope="col" className="pr-4">Windows event</th><th scope="col">Records</th></tr>
              </thead>
              <tbody>
                {data.event_types.map(({ channel = 'Security', description, provider, event_id, count }) => (
                  <tr key={`${channel}:${provider ?? ''}:${event_id}`}>
                    <td className="pr-4">{channel}</td><td className="pr-4">{event_id}</td>
                    <td className="pr-4">
                      {description ?? eventNames[event_id]}
                      {provider && <> <span className="block text-muted-foreground">{provider}</span></>}
                    </td>
                    <td>{count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="text-sm text-muted-foreground">
            {data.detection_pipeline === 'queue_enabled'
              ? 'New receipts queue for ingest and are processed when the delivery runner is online. System and Application failures are operational telemetry.'
              : 'Detection delivery is disabled for these receipts.'}
          </p>
        </>}
    </section>
  );
}
