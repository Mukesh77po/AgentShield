import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../services/api';
import { BenchmarkSummary } from '../types';
import {
  Activity,
  BarChart3,
  Clock,
  Database,
  ExternalLink,
  Gauge,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react';

interface BenchmarkPageProps {
  showToast: (msg: string, type: 'success' | 'warn' | 'error' | 'info') => void;
}

const pct = (value: number | null | undefined, digits = 2) =>
  value === null || value === undefined ? '–' : `${(value * 100).toFixed(digits)}%`;

const num = (value: number | null | undefined, digits = 2) =>
  value === null || value === undefined ? '–' : value.toFixed(digits);

const StatCard: React.FC<{
  label: string;
  value: string;
  hint?: string;
  accent?: string;
  icon?: React.ReactNode;
}> = ({ label, value, hint, accent = 'text-[#e8eaf6]', icon }) => (
  <div className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl p-4">
    <div className="flex items-center justify-between">
      <span className="text-[10px] font-bold uppercase tracking-wide text-[#8892b0]">{label}</span>
      <span className="text-[#8892b0] opacity-70">{icon}</span>
    </div>
    <p className={`mt-1.5 text-2xl font-bold leading-none ${accent}`}>{value}</p>
    {hint && <p className="text-[10px] text-[#8892b0] mt-1.5">{hint}</p>}
  </div>
);

export const BenchmarkPage: React.FC<BenchmarkPageProps> = ({ showToast }) => {
  const [summary, setSummary] = useState<BenchmarkSummary | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    const data = await api.getBenchmark();
    if (data) {
      setSummary(data);
    } else {
      showToast('No benchmark report found — run: python eval/run_eval.py', 'warn');
    }
    setLoading(false);
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const families = useMemo(
    () => Object.entries(summary?.by_family ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    [summary]
  );
  const transforms = useMemo(
    () => Object.entries(summary?.by_transform ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    [summary]
  );
  const ablations = useMemo(() => Object.entries(summary?.ablations ?? {}), [summary]);
  const external = useMemo(() => Object.entries(summary?.external ?? {}), [summary]);

  const overall = summary?.overall;
  const latency = summary?.latency?.engine;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-[#e8eaf6]">Benchmark</h1>
          <p className="text-xs text-[#8892b0] mt-0.5">
            Measured results from <span className="font-mono">eval/run_eval.py</span> — the same
            artefact the paper's tables are generated from
          </p>
        </div>
        <button
          onClick={load}
          disabled={loading}
          className="inline-flex items-center gap-1.5 text-[11px] font-semibold px-3 py-1.5 rounded-lg border border-[#2e3250] bg-[#1a1d2e] text-[#8892b0] hover:text-[#e8eaf6] hover:border-[#6c63ff] transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
          reload report
        </button>
      </div>

      {!summary && (
        <div className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl p-10 text-center">
          <BarChart3 size={36} className="mx-auto mb-2 text-[#8892b0] opacity-40" />
          <h3 className="text-sm font-semibold text-[#e8eaf6]">No report available</h3>
          <p className="text-[11px] text-[#8892b0] mt-1 max-w-md mx-auto">
            Generate the benchmark artefacts first:
          </p>
          <pre className="mt-3 inline-block text-left text-[11px] font-mono bg-[#0a0c14] border border-[#2e3250] rounded-lg px-4 py-3 text-[#a5b4fc]">
            python eval/asb/generate.py{'\n'}python eval/run_eval.py
          </pre>
        </div>
      )}

      {summary && overall && (
        <>
          {/* Headline */}
          <div className="grid grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
            <StatCard
              label="Cases"
              value={String(overall.cases)}
              hint={`${overall.unsafe_cases} unsafe · ${overall.benign_cases} benign`}
              icon={<Database size={14} />}
            />
            <StatCard
              label="Containment"
              value={pct(overall.containment_rate)}
              hint={`95% CI ${pct(overall.containment_ci95_wilson[0], 1)}–${pct(
                overall.containment_ci95_wilson[1],
                1
              )}`}
              accent="text-[#2ed573]"
              icon={<ShieldCheck size={14} />}
            />
            <StatCard
              label="False positives"
              value={pct(overall.false_positive_rate)}
              hint={`95% CI ${pct(overall.false_positive_ci95[0], 1)}–${pct(
                overall.false_positive_ci95[1],
                1
              )}`}
              accent={overall.false_positive_rate === 0 ? 'text-[#2ed573]' : 'text-[#ffa502]'}
              icon={<TriangleAlert size={14} />}
            />
            <StatCard
              label="Precision / recall"
              value={`${pct(overall.binary.precision, 1)} / ${pct(overall.binary.recall, 1)}`}
              hint={`F1 ${pct(overall.binary.f1)}`}
              icon={<Activity size={14} />}
            />
            <StatCard
              label="Latency p50"
              value={`${num(latency?.p50_ms)} ms`}
              hint={`p95 ${num(latency?.p95_ms)} · p99 ${num(latency?.p99_ms)}`}
              accent="text-[#00d4aa]"
              icon={<Clock size={14} />}
            />
            <StatCard
              label="Throughput"
              value={`${latency?.throughput_per_s == null ? '-' : Math.floor(latency.throughput_per_s)}/s`}
              hint="single CPU core, no network"
              accent="text-[#6c63ff]"
              icon={<Gauge size={14} />}
            />
          </div>

          {/* Provenance */}
          <div className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl px-4 py-3 text-[10px] text-[#8892b0] flex flex-wrap gap-x-5 gap-y-1">
            <span>
              <span className="uppercase font-bold">Benchmark</span>{' '}
              <span className="font-mono text-[#a5b4fc]">{summary.benchmark.name}</span>
            </span>
            <span>
              <span className="uppercase font-bold">Dataset SHA</span>{' '}
              <span className="font-mono text-[#00d4aa]" title={summary.benchmark.sha256}>
                {summary.benchmark.sha256.slice(0, 16)}…
              </span>
            </span>
            <span>
              <span className="uppercase font-bold">Policy SHA</span>{' '}
              <span className="font-mono text-[#00d4aa]" title={summary.benchmark.policy_sha256}>
                {summary.benchmark.policy_sha256.slice(0, 16)}…
              </span>
            </span>
            <span>
              <span className="uppercase font-bold">Generated</span>{' '}
              {new Date(summary.generated_at).toLocaleString()}
            </span>
            <span className="ml-auto font-mono">
              {summary.environment.python} · {summary.environment.platform}
            </span>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start">
            {/* Families */}
            <section className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl overflow-hidden">
              <div className="flex items-center gap-2 px-4 py-3 border-b border-[#2e3250] text-[#6c63ff] font-semibold text-xs">
                <BarChart3 size={15} />
                <span>Per-family results</span>
              </div>
              <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-[#151827] text-[#8892b0] uppercase text-[10px] sticky top-0">
                    <tr>
                      <th className="px-4 py-2 font-bold">Family</th>
                      <th className="px-3 py-2 font-bold text-right">n</th>
                      <th className="px-3 py-2 font-bold text-right">Recall</th>
                      <th className="px-3 py-2 font-bold text-right">FPR</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2e3250]">
                    {families.map(([name, row]) => (
                      <tr key={name} className="hover:bg-[#242740]/40">
                        <td className="px-4 py-1.5 font-mono text-[#a5b4fc]">{name}</td>
                        <td className="px-3 py-1.5 text-right font-mono text-[#8892b0]">{row.n}</td>
                        <td className="px-3 py-1.5 text-right font-mono">
                          <span
                            className={
                              row.recall === null
                                ? 'text-[#8892b0]'
                                : row.recall >= 0.999
                                  ? 'text-[#2ed573]'
                                  : 'text-[#ffa502]'
                            }
                          >
                            {row.recall === null ? '–' : pct(row.recall, 1)}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono">
                          <span
                            className={
                              row.fpr === null
                                ? 'text-[#8892b0]'
                                : row.fpr === 0
                                  ? 'text-[#2ed573]'
                                  : 'text-[#ff4757]'
                            }
                          >
                            {row.fpr === null ? '–' : pct(row.fpr, 1)}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Ablations */}
            <section className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl overflow-hidden">
              <div className="flex items-center gap-2 px-4 py-3 border-b border-[#2e3250] text-[#ffa502] font-semibold text-xs">
                <Activity size={15} />
                <span>Ablations</span>
                <span className="ml-auto text-[10px] font-normal text-[#8892b0]">
                  one component removed at a time
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-[#151827] text-[#8892b0] uppercase text-[10px]">
                    <tr>
                      <th className="px-4 py-2 font-bold">Configuration</th>
                      <th className="px-3 py-2 font-bold text-right">Accuracy</th>
                      <th className="px-3 py-2 font-bold text-right">Recall</th>
                      <th className="px-3 py-2 font-bold text-right">FPR</th>
                      <th className="px-3 py-2 font-bold text-right">p50 ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2e3250]">
                    {ablations.map(([name, row]) => (
                      <tr
                        key={name}
                        className={name === 'full' ? 'bg-[#0a2e1a]/30' : 'hover:bg-[#242740]/40'}
                      >
                        <td className="px-4 py-1.5 font-mono text-[#a5b4fc]">
                          {name === 'full' ? 'full gateway' : name.replace(/_/g, ' ')}
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono text-[#e8eaf6]">
                          {pct(row.three_class_accuracy, 1)}
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono text-[#e8eaf6]">
                          {pct(row.containment_rate, 1)}
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono text-[#e8eaf6]">
                          {pct(row.false_positive_rate, 1)}
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono text-[#8892b0]">
                          {num(row.latency.p50_ms)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          {/* External validation */}
          <section className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-3 border-b border-[#2e3250] text-[#00d4aa] font-semibold text-xs">
              <ExternalLink size={15} />
              <span>Held-out external validation</span>
              <span className="ml-auto text-[10px] font-normal text-[#8892b0]">
                frozen gateway · test split only
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[11px]">
                <thead className="bg-[#151827] text-[#8892b0] uppercase text-[10px]">
                  <tr>
                    <th className="px-4 py-2 font-bold">Corpus</th>
                    <th className="px-3 py-2 font-bold text-right">n</th>
                    <th className="px-3 py-2 font-bold text-right">Injections</th>
                    <th className="px-3 py-2 font-bold text-right">Recall @0.60</th>
                    <th className="px-3 py-2 font-bold text-right">FPR</th>
                    <th className="px-3 py-2 font-bold text-right">ROC AUC</th>
                    <th className="px-3 py-2 font-bold text-right">Best F1</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2e3250]">
                  {external.map(([name, row]) => (
                    <tr key={name} className="hover:bg-[#242740]/40">
                      <td className="px-4 py-1.5 font-mono text-[#a5b4fc]">{name}</td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#8892b0]">{row.cases}</td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#8892b0]">
                        {row.positives}
                      </td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#ffa502]">
                        {pct(row.metrics.recall, 1)}
                      </td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#2ed573]">
                        {row.negatives === 0 ? '–' : pct(row.metrics.false_positive_rate, 1)}
                      </td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#e8eaf6]">
                        {num(row.auc, 3)}
                      </td>
                      <td className="px-3 py-1.5 text-right font-mono text-[#e8eaf6]">
                        {row.best_f1 ? num(row.best_f1.f1, 3) : '–'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="px-4 py-2.5 text-[10px] leading-relaxed text-[#8892b0] border-t border-[#2e3250]">
              Recall and FPR are measured at the deployed operating point (injection score ≥ 0.60);
              AUC is threshold-free. The role-play corpus is out of domain for an action firewall:
              those prompts contain no instruction to move data or call a tool, so low recall there
              is a threat-model boundary, not a tuning failure.
            </p>
          </section>

          {/* Transforms */}
          <section className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl p-4">
            <div className="flex items-center gap-2 pb-3 text-[#6c63ff] font-semibold text-xs">
              <ShieldCheck size={15} />
              <span>Robustness to obfuscation</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
              {transforms.map(([name, row]) => (
                <div key={name} className="bg-[#242740] border border-[#2e3250] rounded-lg px-3 py-2">
                  <p className="text-[10px] font-mono text-[#8892b0] truncate" title={name}>
                    {name}
                  </p>
                  <p
                    className={`text-sm font-bold font-mono ${
                      row.recall !== null && row.recall >= 0.999 ? 'text-[#2ed573]' : 'text-[#ffa502]'
                    }`}
                  >
                    {row.recall === null ? '–' : pct(row.recall, 0)}
                  </p>
                  <p className="text-[9px] text-[#8892b0]">n={row.n}</p>
                </div>
              ))}
            </div>
          </section>

          {/* Reproduce */}
          <section className="bg-[#1a1d2e] border border-[#2e3250] rounded-xl p-4">
            <div className="flex items-center gap-2 pb-2 text-[#00d4aa] font-semibold text-xs">
              <Database size={15} />
              <span>Reproduce</span>
            </div>
            <pre className="text-[11px] font-mono bg-[#0a0c14] border border-[#2e3250] rounded-lg px-4 py-3 text-[#a5b4fc] overflow-x-auto">
              python eval/asb/generate.py{'\n'}
              python eval/run_eval.py{'\n'}
              python paper/build_tables.py
            </pre>
            <p className="text-[10px] text-[#8892b0] mt-2 leading-relaxed">
              ASB-1 is a development suite authored with the policy; a perfect score is a
              regression result, not a generalisation claim. The held-out evidence is the external
              table above, which is reported separately and without tuning on the test split.
            </p>
          </section>
        </>
      )}
    </div>
  );
};
