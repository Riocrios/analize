import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Binary,
  BookOpen,
  Compass,
  Cpu,
  FileCode2,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Menu,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react';
import { SECP256K1_G, toHex256 } from './crypto/secp256k1';
import { ALGORITHM_SPECS } from './crypto/algorithms';
import { runAllCryptoTests } from './crypto/testRunner';
import {
  ActiveTarget,
  BenchmarkRecord,
  HistoryItem,
  LogEntry,
  NumberFormat,
  TAB_ITEMS,
  TabId,
  TelemetryData,
  VerificationResultRecord,
} from './types/lab';
import {
  AddressAnalyzerTab,
  CoordinateAnalyzerTab,
  MathematicsTab,
  PublicKeyAnalyzerTab,
} from './components/TabAnalyzers';
import {
  AlgorithmLabTab,
  BenchmarksTab,
  ResearchEngineTab,
} from './components/TabResearchAndAlgos';
import { DashboardTab, ResultsTab, SettingsTab } from './components/TabSystemViews';

const TAB_ICONS: Record<TabId, React.ReactNode> = {
  dashboard: <LayoutDashboard className="w-4 h-4 shrink-0" />,
  address: <Compass className="w-4 h-4 shrink-0" />,
  pubkey: <KeyRound className="w-4 h-4 shrink-0" />,
  coordinates: <Binary className="w-4 h-4 shrink-0" />,
  mathematics: <BookOpen className="w-4 h-4 shrink-0" />,
  algorithms: <Cpu className="w-4 h-4 shrink-0" />,
  research: <FlaskConical className="w-4 h-4 shrink-0" />,
  benchmarks: <Activity className="w-4 h-4 shrink-0" />,
  results: <ShieldCheck className="w-4 h-4 shrink-0" />,
  settings: <Settings className="w-4 h-4 shrink-0" />,
};

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [format, setFormat] = useState<NumberFormat>('hex');
  const [activeTarget, setActiveTarget] = useState<ActiveTarget>({
    label: 'Генератор G (k = 1)',
    point: SECP256K1_G,
    source: 'SECP256K1_G',
  });

  const [telemetry, setTelemetry] = useState<TelemetryData | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [benchmarks, setBenchmarks] = useState<BenchmarkRecord[]>([]);
  const [verifications, setVerifications] = useState<VerificationResultRecord[]>([]);
  const [testSummary, setTestSummary] = useState(() => runAllCryptoTests());

  const fetchTelemetry = useCallback(async () => {
    try {
      const res = await fetch('/api/telemetry');
      if (res.ok) setTelemetry(await res.json());
    } catch {
      // ignore transient poll failure
    }
  }, []);

  const loadPersisted = useCallback(async () => {
    try {
      const [logsRes, histRes, benchRes] = await Promise.all([
        fetch('/api/logs'),
        fetch('/api/history'),
        fetch('/api/benchmarks'),
      ]);
      if (logsRes.ok) {
        const d = await logsRes.json();
        setLogs(d.items || []);
      }
      if (histRes.ok) {
        const d = await histRes.json();
        setHistory(d.items || []);
      }
      if (benchRes.ok) {
        const d = await benchRes.json();
        setBenchmarks(d.items || []);
      }
    } catch {
      // offline fallback
    }
  }, []);

  useEffect(() => {
    fetchTelemetry();
    loadPersisted();
    const timer = setInterval(fetchTelemetry, 4000);
    return () => clearInterval(timer);
  }, [fetchTelemetry, loadPersisted]);

  const handleLog = useCallback(
    async (level: 'INFO' | 'VERIFY' | 'WARN' | 'ERROR', source: string, message: string) => {
      const tempEntry: LogEntry = {
        id: Date.now() + Math.floor(Math.random() * 1000),
        created_at: new Date().toISOString(),
        level,
        source,
        message,
      };
      setLogs((prev) => [tempEntry, ...prev].slice(0, 200));
      try {
        await fetch('/api/logs', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ level, source, message }),
        });
      } catch {
        // local state kept
      }
    },
    []
  );

  const handleRecordHistory = useCallback(
    async (
      module: string,
      inputSummary: string,
      resultSummary: string,
      verified: boolean,
      elapsedMs: number,
      operations = 1
    ) => {
      try {
        const res = await fetch('/api/history', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ module, inputSummary, resultSummary, verified, elapsedMs, operations }),
        });
        if (res.ok) {
          const histRes = await fetch('/api/history');
          if (histRes.ok) setHistory((await histRes.json()).items || []);
        }
      } catch {
        // ignore
      }
    },
    []
  );

  const handleSaveBenchmark = useCallback(async (rec: BenchmarkRecord) => {
    setBenchmarks((prev) => [rec, ...prev]);
    try {
      await fetch('/api/benchmarks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          algorithmId: rec.algorithm_id,
          rangeBits: rec.range_bits,
          operations: rec.operations,
          elapsedMs: rec.elapsed_ms,
          memoryBytes: rec.memory_bytes,
          verified: rec.verified === 1,
        }),
      });
    } catch {
      // ignore
    }
  }, []);

  const handleRunTests = useCallback(() => {
    const res = runAllCryptoTests();
    setTestSummary(res);
    handleLog(
      res.failed === 0 ? 'VERIFY' : 'ERROR',
      'TEST SUITE',
      `Автотести: ${res.passed}/${res.total} пройдено за ${res.totalMs.toFixed(1)} мс.`
    );
  }, [handleLog]);

  const handleExportReport = useCallback(() => {
    const lines: string[] = [
      '# secp256k1 Research & Recovery Lab — Математичний та дослідницький звіт',
      `Дата формування: ${new Date().toISOString()}`,
      '',
      '## 1. Активна точка кривої',
      `- Мітка: ${activeTarget.label}`,
      `- X (HEX): 0x${toHex256(activeTarget.point.x)}`,
      `- Y (HEX): 0x${toHex256(activeTarget.point.y)}`,
      '',
      '## 2. Результати автоматичного тестування',
      `- Пройдено: ${testSummary.passed} / ${testSummary.total} (${testSummary.totalMs.toFixed(2)} мс)`,
      ...testSummary.results.map(
        (t) => `- [${t.passed ? 'PASS' : 'FAIL'}] ${t.id} (${t.category}): ${t.name} — ${t.detail}`
      ),
      '',
      '## 3. Порівняльна таблиця алгоритмів ECDLP',
      '| Алгоритм | Складність часу | Памʼять | Застосовність до 256-біт випадкового ключа |',
      '| --- | --- | --- | --- |',
      ...ALGORITHM_SPECS.map(
        (a) => `| ${a.name} | ${a.timeComplexity} | ${a.spaceComplexity} | ${a.suitabilityNote} |`
      ),
      '',
      '## 4. Результати бенчмарків',
      ...(benchmarks.length === 0
        ? ['Бенчмарки ще не запускалися.']
        : [
            '| Алгоритм | Ширина | Операцій | Час (мс) | Памʼять (Б) | Верифікація |',
            '| --- | --- | --- | --- | --- | --- |',
            ...benchmarks
              .slice(0, 40)
              .map(
                (b) =>
                  `| ${b.algorithm_id} | 2^${b.range_bits} | ${b.operations} | ${b.elapsed_ms.toFixed(2)} | ${b.memory_bytes} | ${b.verified ? 'VERIFIED' : 'NO'} |`
              ),
          ]),
      '',
      '## 5. Верифіковані відновлення (Q_cand = k·G == Q_target)',
      ...(verifications.length === 0
        ? ['Немає зафіксованих відновлень у поточній сесії.']
        : verifications.map(
            (v) => `- ${v.timestamp} · ${v.algorithm} · ops=${v.operations} · ${v.elapsedMs.toFixed(2)} мс · ${v.note}`
          )),
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secp256k1_lab_report_${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
    handleLog('INFO', 'REPORT', 'Експортовано звіт Markdown (без розкриття секретних скалярів).');
  }, [activeTarget, benchmarks, handleLog, testSummary, verifications]);

  const currentTabMeta = TAB_ITEMS.find((t) => t.id === activeTab)!;

  return (
    <div className="min-h-screen bg-[#07090E] text-slate-100 flex">
      {/* Left Navigation Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0B0F18] border-r border-slate-800/90 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-12 px-4 border-b border-slate-800/90 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2 font-semibold text-sm tracking-tight text-slate-100 whitespace-nowrap">
            <FileCode2 className="w-4 h-4 text-cyan-400" />
            <span>secp256k1 Lab</span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1 text-slate-400 hover:text-slate-100"
            aria-label="Закрити меню"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto p-2.5 space-y-1">
          {TAB_ITEMS.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2 rounded text-left transition-colors ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <span className={active ? 'text-cyan-400' : 'text-slate-400'}>{TAB_ICONS[item.id]}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold tracking-wide truncate">{item.label}</div>
                  <div className="text-[11px] text-slate-400 truncate">{item.shortDesc}</div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/90 text-[11px] text-slate-400 space-y-1">
          <div className="font-mono text-slate-300">Поле F_p: 2²⁵⁶ − 2³² − 977</div>
          <div>Арифметика: Exact BigInt</div>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Telemetry Bar (3 zones) */}
        <header className="h-12 px-4 lg:px-6 border-b border-slate-800/90 bg-[#0B0F18] flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 text-slate-300 hover:text-white border border-slate-800 rounded"
              aria-label="Відкрити навігацію"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-sm font-semibold text-slate-100 truncate whitespace-nowrap">
              {currentTabMeta.label}
            </div>
          </div>

          <div className="hidden md:flex items-center gap-5 text-xs font-mono text-slate-300 tabular-nums whitespace-nowrap shrink-0">
            <span>
              CPU: {telemetry ? `${telemetry.cpuUsagePercent.toFixed(1)}%` : '—'}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span>
              RAM: {telemetry ? `${telemetry.hostRamUsedMb}/${telemetry.hostRamTotalMb} МБ` : '—'}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <div className="flex items-center gap-0.5 bg-[#07090E] border border-slate-800 rounded p-0.5">
              {(['hex', 'dec'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setFormat(m)}
                  className={`px-2 py-0.5 text-[11px] rounded transition-colors ${
                    format === m ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          <div className="shrink-0">
            <button
              type="button"
              onClick={handleExportReport}
              className="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded transition-colors whitespace-nowrap shrink-0"
            >
              EXPORT REPORT
            </button>
          </div>
        </header>

        {/* Active Tab Viewport */}
        <main className="flex-1 p-4 lg:p-6 overflow-y-auto">
          <div className="max-w-7xl mx-auto">
            {activeTab === 'dashboard' && (
              <DashboardTab
                format={format}
                activeTarget={activeTarget}
                telemetry={telemetry}
                logs={logs}
                history={history}
                benchmarks={benchmarks}
                testSummary={testSummary}
                onNavigate={setActiveTab}
                onSetActiveTarget={setActiveTarget}
                onLog={handleLog}
                onExportReport={handleExportReport}
                onRunQuickTests={handleRunTests}
              />
            )}

            {activeTab === 'address' && (
              <AddressAnalyzerTab
                format={format}
                activeTarget={activeTarget}
                onSetActiveTarget={setActiveTarget}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'pubkey' && (
              <PublicKeyAnalyzerTab
                format={format}
                activeTarget={activeTarget}
                onSetActiveTarget={setActiveTarget}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'coordinates' && (
              <CoordinateAnalyzerTab
                format={format}
                activeTarget={activeTarget}
                onSetActiveTarget={setActiveTarget}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'mathematics' && (
              <MathematicsTab
                format={format}
                activeTarget={activeTarget}
                onSetActiveTarget={setActiveTarget}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'algorithms' && (
              <AlgorithmLabTab
                format={format}
                activeTarget={activeTarget}
                benchmarks={benchmarks}
                onSaveBenchmark={handleSaveBenchmark}
                onAddVerificationResult={(r) => setVerifications((p) => [r, ...p])}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'research' && (
              <ResearchEngineTab
                format={format}
                activeTarget={activeTarget}
                benchmarks={benchmarks}
                onSaveBenchmark={handleSaveBenchmark}
                onAddVerificationResult={(r) => setVerifications((p) => [r, ...p])}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'benchmarks' && (
              <BenchmarksTab
                format={format}
                activeTarget={activeTarget}
                benchmarks={benchmarks}
                onSaveBenchmark={handleSaveBenchmark}
                onAddVerificationResult={(r) => setVerifications((p) => [r, ...p])}
                onLog={handleLog}
                onRecordHistory={handleRecordHistory}
              />
            )}

            {activeTab === 'results' && (
              <ResultsTab
                verifications={verifications}
                history={history}
                benchmarks={benchmarks}
                onExportReport={handleExportReport}
                onClearHistory={async () => {
                  await fetch('/api/history', { method: 'DELETE' });
                  setHistory([]);
                  handleLog('INFO', 'RESULTS', 'SQLite-історію досліджень очищено.');
                }}
              />
            )}

            {activeTab === 'settings' && (
              <SettingsTab
                format={format}
                onChangeFormat={setFormat}
                testSummary={testSummary}
                onRunTests={handleRunTests}
                onClearLogs={async () => {
                  await fetch('/api/logs', { method: 'DELETE' });
                  setLogs([]);
                }}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
