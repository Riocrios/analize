import React, { useEffect, useState } from 'react';
import {
  analyzePointAlgebra,
  parseBigIntInput,
  parsePublicKey,
  SECP256K1_G,
  toHex256,
} from '../crypto/secp256k1';
import { decodeBitcoinAddress } from '../crypto/bitcoinAddress';
import { runAllCryptoTests } from '../crypto/testRunner';
import {
  ActiveTarget,
  BenchmarkRecord,
  HistoryItem,
  LogEntry,
  NumberFormat,
  TabId,
  TelemetryData,
  VerificationResultRecord,
} from '../types/lab';
import { ComplexityBenchmarkChart, EllipticCurvePlot } from './SvgCharts';

interface DashboardProps {
  format: NumberFormat;
  activeTarget: ActiveTarget;
  telemetry: TelemetryData | null;
  logs: LogEntry[];
  history: HistoryItem[];
  benchmarks: BenchmarkRecord[];
  testSummary: ReturnType<typeof runAllCryptoTests>;
  onNavigate: (tab: TabId) => void;
  onSetActiveTarget: (target: ActiveTarget) => void;
  onLog: (level: 'INFO' | 'VERIFY' | 'WARN' | 'ERROR', source: string, message: string) => void;
  onExportReport: () => void;
  onRunQuickTests: () => void;
}

export const DashboardTab: React.FC<DashboardProps> = ({
  format,
  activeTarget,
  telemetry,
  logs,
  history,
  benchmarks,
  testSummary,
  onNavigate,
  onSetActiveTarget,
  onLog,
  onExportReport,
  onRunQuickTests,
}) => {
  const [quickInput, setQuickInput] = useState('');
  const [quickMsg, setQuickMsg] = useState<string | null>(null);
  const alg = analyzePointAlgebra(activeTarget.point);

  const handleQuickAnalyze = () => {
    const val = quickInput.trim();
    if (!val) return;
    try {
      if (val.includes(',')) {
        const [xs, ys] = val.split(',').map((s) => s.trim());
        const x = parseBigIntInput(xs, 'auto');
        const y = parseBigIntInput(ys, 'auto');
        const check = analyzePointAlgebra({ x, y, infinity: false });
        if (!check.groupOrderValid) throw new Error('Точка (X, Y) не належить secp256k1.');
        onSetActiveTarget({ label: `Point (${toHex256(x).slice(0, 8)}…)`, point: { x, y, infinity: false }, source: 'DASHBOARD' });
        setQuickMsg('● Координати (X, Y) валідні та встановлені активною ціллю.');
        onLog('VERIFY', 'DASHBOARD', 'Швидка перевірка (X, Y) пройдена.');
      } else if (/^(02|03|04)/.test(val.toLowerCase()) && val.length >= 64) {
        const parsed = parsePublicKey(val);
        onSetActiveTarget({ label: `PubKey ${parsed.compressedHex.slice(0, 12)}…`, point: parsed.point, source: 'DASHBOARD' });
        setQuickMsg(`● Валідний ${parsed.format} SEC-ключ встановлено активною ціллю.`);
        onLog('VERIFY', 'DASHBOARD', `Декодовано ${parsed.format} публічний ключ.`);
      } else {
        const addr = decodeBitcoinAddress(val);
        if (addr.taprootPoint) {
          onSetActiveTarget({ label: `Taproot ${addr.address.slice(0, 10)}…`, point: addr.taprootPoint, source: 'DASHBOARD' });
          setQuickMsg(`● Taproot-адресу декодовано; x-only точку завантажено в ціль Q.`);
        } else {
          setQuickMsg(`● Адреса ${addr.type} (${addr.encoding}) валідна · payload=0x${addr.payloadHex.slice(0, 16)}…`);
        }
        onLog('VERIFY', 'DASHBOARD', `Перевірено адресу ${addr.type} (${addr.encoding}).`);
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setQuickMsg(`✖ ${msg}`);
      onLog('ERROR', 'DASHBOARD', msg);
    }
  };

  return (
    <div className="space-y-6">
      {/* 4-column Telemetry & Verification Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="text-xs text-slate-400">Завантаження CPU / GPU</div>
          <div className="text-2xl font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {telemetry ? `${telemetry.cpuUsagePercent.toFixed(1)}%` : '—'}
            <span className="text-xs font-normal text-slate-400 ml-2">
              {telemetry ? `${telemetry.cpuCores} ядер` : ''}
            </span>
          </div>
          <div className="text-xs text-slate-400 mt-1 truncate">
            {telemetry ? telemetry.gpuStatus : 'Опитування хоста...'}
          </div>
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="text-xs text-slate-400">Використання RAM (Хост / Процес)</div>
          <div className="text-2xl font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {telemetry ? `${telemetry.hostRamUsedMb}` : '—'}
            <span className="text-xs font-normal text-slate-400 ml-1.5">
              / {telemetry ? `${telemetry.hostRamTotalMb} МБ` : ''}
            </span>
          </div>
          <div className="text-xs font-mono text-slate-400 mt-1 tabular-nums">
            Node RSS: {telemetry ? `${telemetry.processRssMb} МБ` : '—'}
          </div>
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="text-xs text-slate-400">Активна точка кривої Q</div>
          <div className="text-sm font-mono font-semibold text-cyan-300 mt-1.5 truncate">
            {activeTarget.label}
          </div>
          <div className={`text-xs mt-2 font-medium ${alg.groupOrderValid ? 'text-emerald-400' : 'text-rose-400'}`}>
            {alg.groupOrderValid ? '● n·Q = O верифіковано' : '✖ Поза кривою'}
          </div>
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="text-xs text-slate-400">Автоматичні тести ядра</div>
          <div className="text-2xl font-mono font-semibold text-emerald-400 mt-1 tabular-nums">
            {testSummary.passed} / {testSummary.total}
          </div>
          <div className="flex items-center justify-between text-xs text-slate-400 mt-1">
            <span className="font-mono">{testSummary.totalMs.toFixed(1)} мс</span>
            <button
              type="button"
              onClick={onRunQuickTests}
              className="text-cyan-400 hover:text-cyan-300 underline underline-offset-2"
            >
              Перезапустити
            </button>
          </div>
        </div>
      </div>

      {/* Quick Unified Input Console */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Швидкий вхід: Bitcoin-адреса, публічний ключ SEC або координати X, Y</h2>
            <p className="text-xs text-slate-400">
              Автоматично розпізнає Base58/Bech32/Taproot, 02/03/04 SEC-ключі або пару координат через кому.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate('benchmarks')}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              RUN BENCHMARK
            </button>
            <button
              type="button"
              onClick={onExportReport}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-cyan-300 rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              EXPORT REPORT
            </button>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={quickInput}
            onChange={(e) => setQuickInput(e.target.value)}
            placeholder="Напр.: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 або 1BgGZ9..."
            className="flex-1 bg-[#07090E] border border-slate-700 focus:border-cyan-500 rounded px-3 py-2 text-xs font-mono text-slate-100 outline-none"
          />
          <button
            type="button"
            onClick={handleQuickAnalyze}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded whitespace-nowrap shrink-0"
          >
            ANALYZE
          </button>
          <button
            type="button"
            onClick={() => onNavigate('coordinates')}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 font-medium text-xs rounded border border-slate-700 whitespace-nowrap shrink-0"
          >
            VALIDATE POINT
          </button>
        </div>

        {quickMsg && <div className="text-xs font-mono text-slate-200">{quickMsg}</div>}

        <div className="pt-2 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
          <div className="truncate text-slate-300">
            <span className="text-slate-500">X: </span>
            {format === 'hex' ? '0x' + toHex256(activeTarget.point.x) : activeTarget.point.x.toString()}
          </div>
          <div className="truncate text-slate-300">
            <span className="text-slate-500">Y: </span>
            {format === 'hex' ? '0x' + toHex256(activeTarget.point.y) : activeTarget.point.y.toString()}
          </div>
        </div>
      </div>

      {/* Charts Split */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <EllipticCurvePlot highlightMultiple={6} />
        <ComplexityBenchmarkChart records={benchmarks} />
      </div>

      {/* Operation Log & Research History */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">Журнал операцій (секретні ключі автоматично приховуються)</h3>
            <span className="text-xs font-mono text-slate-400">{logs.length} записів</span>
          </div>
          <div className="h-56 overflow-y-auto space-y-1.5 font-mono text-xs pr-1">
            {logs.length === 0 ? (
              <div className="text-slate-500 py-4">Журнал порожній.</div>
            ) : (
              logs.map((entry) => (
                <div key={entry.id} className="p-2 bg-[#07090E] border border-slate-800/70 rounded flex items-start gap-2">
                  <span
                    className={`shrink-0 font-semibold ${
                      entry.level === 'VERIFY'
                        ? 'text-emerald-400'
                        : entry.level === 'ERROR'
                        ? 'text-rose-400'
                        : entry.level === 'WARN'
                        ? 'text-amber-400'
                        : 'text-cyan-400'
                    }`}
                  >
                    [{entry.level}]
                  </span>
                  <div className="min-w-0 flex-1">
                    <span className="text-slate-400">{entry.created_at.slice(11, 19)} · {entry.source}: </span>
                    <span className="text-slate-200 break-words">{entry.message}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#0E131D] border border-slate-800 rounded-md p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-100">Історія досліджень (SQLite)</h3>
            <span className="text-xs font-mono text-slate-400">{history.length} записів</span>
          </div>
          <div className="h-56 overflow-y-auto pr-1">
            {history.length === 0 ? (
              <div className="text-xs text-slate-500 py-4">Історія досліджень порожня.</div>
            ) : (
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-1.5 pr-2 font-medium">Модуль</th>
                    <th className="py-1.5 pr-2 font-medium">Результат</th>
                    <th className="py-1.5 font-medium text-right">Час</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {history.slice(0, 30).map((h) => (
                    <tr key={h.id}>
                      <td className="py-1.5 pr-2 text-cyan-300">{h.module}</td>
                      <td className="py-1.5 pr-2 text-slate-300 truncate max-w-[220px]">{h.result_summary}</td>
                      <td className="py-1.5 text-right text-slate-400 tabular-nums">{h.elapsed_ms.toFixed(1)} мс</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export const ResultsTab: React.FC<{
  verifications: VerificationResultRecord[];
  history: HistoryItem[];
  benchmarks: BenchmarkRecord[];
  onExportReport: () => void;
  onClearHistory: () => void;
}> = ({ verifications, history, benchmarks, onExportReport, onClearHistory }) => {
  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Верифіковані результати та наукові звіти</h2>
          <p className="text-xs text-slate-400">
            Усі відновлені кандидати проходять обовʼязкову перевірку Q_candidate = k_candidate·G == Q_target перед фіксацією.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onClearHistory}
            className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 rounded border border-slate-700 whitespace-nowrap shrink-0"
          >
            Очистити SQLite-історію
          </button>
          <button
            type="button"
            onClick={onExportReport}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded whitespace-nowrap shrink-0"
          >
            EXPORT REPORT (Markdown)
          </button>
        </div>
      </div>

      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">
          Підтверджені відновлення та доказові експерименти ({verifications.length})
        </h3>
        {verifications.length === 0 ? (
          <div className="text-xs text-slate-400">
            Виконайте пошук або експеримент у вкладках ALGORITHM LAB чи RESEARCH ENGINE, щоб зафіксувати верифіковані результати.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">Модуль / Алгоритм</th>
                  <th className="py-2 pr-3 font-medium">Ціль</th>
                  <th className="py-2 pr-3 font-medium">Операцій</th>
                  <th className="py-2 pr-3 font-medium">Час</th>
                  <th className="py-2 pr-3 font-medium">Примітка</th>
                  <th className="py-2 font-medium text-right">Статус</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {verifications.map((v) => (
                  <tr key={v.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{v.algorithm}</td>
                    <td className="py-2 pr-3 font-mono text-slate-200">{v.targetSummary}</td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-slate-200">{v.operations.toLocaleString()}</td>
                    <td className="py-2 pr-3 font-mono tabular-nums text-slate-200">{v.elapsedMs.toFixed(2)} мс</td>
                    <td className="py-2 pr-3 text-slate-300">{v.note}</td>
                    <td className="py-2 text-right text-emerald-400 font-medium">● k·G == Q</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5">
        <h3 className="text-sm font-semibold text-slate-100 mb-3">
          Повна історія операцій лабораторії ({history.length}) · Збережено бенчмарків: {benchmarks.length}
        </h3>
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-medium">Час (UTC)</th>
                <th className="py-2 pr-3 font-medium">Модуль</th>
                <th className="py-2 pr-3 font-medium">Вхідні дані</th>
                <th className="py-2 pr-3 font-medium">Результат</th>
                <th className="py-2 font-medium text-right">Час (мс)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {history.map((h) => (
                <tr key={h.id}>
                  <td className="py-2 pr-3 text-slate-400">{h.created_at.slice(0, 19).replace('T', ' ')}</td>
                  <td className="py-2 pr-3 text-cyan-300">{h.module}</td>
                  <td className="py-2 pr-3 text-slate-300 truncate max-w-[200px]">{h.input_summary}</td>
                  <td className="py-2 pr-3 text-slate-200 truncate max-w-[260px]">{h.result_summary}</td>
                  <td className="py-2 text-right text-slate-300 tabular-nums">{h.elapsed_ms.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export const SettingsTab: React.FC<{
  format: NumberFormat;
  onChangeFormat: (fmt: NumberFormat) => void;
  testSummary: ReturnType<typeof runAllCryptoTests>;
  onRunTests: () => void;
  onClearLogs: () => void;
}> = ({ format, onChangeFormat, testSummary, onRunTests, onClearLogs }) => {
  const [desktopFiles, setDesktopFiles] = useState<Array<{ name: string; content: string }>>([]);
  const [selectedFile, setSelectedFile] = useState<string>('');

  useEffect(() => {
    fetch('/api/desktop-bundle')
      .then((r) => r.json())
      .then((d) => {
        if (Array.isArray(d.files) && d.files.length > 0) {
          setDesktopFiles(d.files);
          setSelectedFile(d.files[0].name);
        }
      })
      .catch(() => {});
  }, []);

  const currentFile = desktopFiles.find((f) => f.name === selectedFile);

  const downloadFile = (name: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name.split('/').pop() || name;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <h2 className="text-base font-semibold text-slate-100">Налаштування лабораторії та політика безпеки</h2>
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <div className="text-sm font-medium text-slate-200">Формат відображення 256-бітних координат</div>
            <div className="text-xs text-slate-400">Перемикач між шістнадцятковим (HEX) та десятковим (DEC) поданням.</div>
          </div>
          <div className="flex items-center gap-1 bg-[#07090E] border border-slate-800 rounded p-0.5">
            {(['hex', 'dec'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onChangeFormat(m)}
                className={`px-3 py-1.5 text-xs font-mono rounded ${
                  format === m ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {m.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="text-xs text-slate-300 leading-relaxed max-w-2xl">
            <span className="font-semibold text-slate-100">Політика безпеки (Local-Only): </span>
            приватні ключі не передаються на зовнішні сервери і не записуються у відкритому вигляді в журнали SQLite.
            Усі відновлені кандидати проходять перевірку <span className="font-mono text-cyan-300">Q_cand = k·G == Q_target</span>.
          </div>
          <button
            type="button"
            onClick={onClearLogs}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 rounded border border-slate-700 whitespace-nowrap shrink-0"
          >
            Очистити журнал операцій
          </button>
        </div>
      </div>

      {/* Automated Verification Test Suite */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Автоматичне тестування криптографічного ядра ({testSummary.passed}/{testSummary.total} пройдено · {testSummary.totalMs.toFixed(1)} мс)
            </h3>
            <p className="text-xs text-slate-400">
              Перевірка еталонних векторів secp256k1, граничних точок, алгоритмів ECDLP та атак на ECDSA.
            </p>
          </div>
          <button
            type="button"
            onClick={onRunTests}
            className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs rounded whitespace-nowrap shrink-0"
          >
            Запустити всі тести ({testSummary.total})
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-medium">ID</th>
                <th className="py-2 pr-3 font-medium">Категорія</th>
                <th className="py-2 pr-3 font-medium">Тест</th>
                <th className="py-2 pr-3 font-medium">Деталі верифікації</th>
                <th className="py-2 font-medium text-right">Статус</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {testSummary.results.map((tc) => (
                <tr key={tc.id}>
                  <td className="py-2 pr-3 font-mono text-slate-400">{tc.id}</td>
                  <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">{tc.category}</td>
                  <td className="py-2 pr-3 text-slate-100 font-medium">{tc.name}</td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{tc.detail}</td>
                  <td className={`py-2 text-right font-mono whitespace-nowrap ${tc.passed ? 'text-emerald-400' : 'text-rose-400'}`}>
                    {tc.passed ? `● PASS (${tc.elapsedMs.toFixed(1)}ms)` : '✖ FAIL'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Lubuntu Desktop Package Inspector & Exporter */}
      <div className="bg-[#0E131D] border border-slate-800 rounded-md p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Пакет для Linux Lubuntu (Python 3 / PySide6 / C++ / Інсталятор / Desktop Launcher / Документація)
            </h3>
            <p className="text-xs text-slate-400">
              Вихідний код нативної Linux-версії, інсталятор <span className="font-mono">install_lubuntu.sh</span> та ярлик <span className="font-mono">secp256k1-lab.desktop</span>.
            </p>
          </div>
          {currentFile && (
            <button
              type="button"
              onClick={() => downloadFile(currentFile.name, currentFile.content)}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300 rounded border border-slate-700 whitespace-nowrap shrink-0"
            >
              Завантажити файл ({currentFile.name.split('/').pop()})
            </button>
          )}
        </div>

        {desktopFiles.length > 0 && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-4 space-y-1 max-h-72 overflow-y-auto pr-1">
              {desktopFiles.map((f) => (
                <button
                  key={f.name}
                  type="button"
                  onClick={() => setSelectedFile(f.name)}
                  className={`w-full text-left px-2.5 py-1.5 rounded text-xs font-mono truncate ${
                    selectedFile === f.name
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                      : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  {f.name}
                </button>
              ))}
            </div>
            <div className="lg:col-span-8">
              <pre className="h-72 overflow-auto p-3 bg-[#07090E] border border-slate-800 rounded text-[11px] font-mono text-slate-300 leading-relaxed">
                {currentFile?.content || ''}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
