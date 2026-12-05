import { HuntView } from '@/components/hunt/HuntView';

export const metadata = {
  title: 'Threat Hunting',
};

export default function HuntPage() {
  if (process.env.NEXT_PUBLIC_AISOC_STAGING_NO_LAKE === '1') {
    return (
      <section className="space-y-2 p-4">
        <h1 className="text-xl font-semibold">Threat Hunting</h1>
        <p>The event lake is disabled for this pilot. Windows receipt counts are available in Connectors.</p>
      </section>
    );
  }
  return <HuntView />;
}
