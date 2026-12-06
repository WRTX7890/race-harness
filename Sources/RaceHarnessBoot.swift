//
//  RaceHarnessBoot.swift — интеграция стенда гонки в iOS-приложение.
//
//  Подключение:
//   1. race_harness.c / race_harness.h / rh_barrier.h в таргет.
//   2. Bridging header: #include "race_harness.h"
//   3. Этот файл + App.swift (@main) в таргет.
//   4. Те же entitlements, что в рабочей сборке (IOServiceOpen проходит).
//
//  ВАЖНО: этот Swift рассчитан на race_harness.h, где в rh_cfg_t есть поля
//  reg_spam, post_close_us, lock_during, probe. Если лежит старый .h без них —
//  сборка упадёт на c.reg_spam = … (приведите .c/.h/.swift к одному комплекту).
//

import SwiftUI

// MARK: - Контроллер стенда

@MainActor
final class RaceHarnessController: ObservableObject {
    @Published var running = false
    @Published var statusText = "готов"
    @Published var logTail: [String] = []

    private var worker: Thread?
    private var logTimer: Timer?

    // nonisolated: читается из фонового потока без предупреждений Swift 6.
    nonisolated private var documentsDir: String {
        NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true)[0]
    }

    func start(phase: String, iters: Int, delayMin: Int, delayMax: Int, delayStep: Int,
               holdMs: Int, storm: Int, regSpam: Int, postCloseUs: Int,
               lockDuring: Int, probe: Bool) {
        guard !running else { return }
        running = true
        statusText = probe ? "калибровка селекторов…" : "гонка запущена"

        let cfg = RaceConfig(phase: phase, iters: iters,
                             delayMin: delayMin, delayMax: delayMax, delayStep: delayStep,
                             holdMs: holdMs, storm: storm,
                             regSpam: regSpam, postCloseUs: postCloseUs,
                             lockDuring: lockDuring, probe: probe)

        // Читаем каталог на MainActor ДО создания потока.
        let dir = documentsDir

        let thread = Thread { [weak self] in
            rh_init(dir)
            defer {
                rh_deinit()
                Task { @MainActor in
                    self?.running = false
                    self?.statusText = "остановлено"
                }
            }

            if cfg.probe {
                _ = rh_probe_selectors()
            } else {
                var c = rh_cfg_t()
                c.phase = cfg.rhPhase
                c.iters = UInt64(cfg.iters)
                c.delay_min_us = UInt64(cfg.delayMin)
                c.delay_max_us = UInt64(cfg.delayMax)
                c.delay_step_us = UInt64(cfg.delayStep)
                c.hold_ms = Int32(cfg.holdMs)
                c.storm_threads = Int32(cfg.storm)
                c.storm_ms = 300
                // Новые поля движка (рецепт GLM):
                c.reg_spam = UInt64(cfg.regSpam)
                c.post_close_us = UInt64(cfg.postCloseUs)
                c.lock_during = Int32(cfg.lockDuring)
                c.probe = 0
                _ = rh_run(&c)
            }
        }
        thread.name = "race-worker"
        thread.start()
        worker = thread
        startLogPolling()
    }

    func stop() {
        rh_stop()
        statusText = "останавливаю…"
    }

    func resetState() {
        rh_init(documentsDir)
        rh_reset_state()
        rh_deinit()
        statusText = "состояние сброшено"
        refreshLogTail()
    }

    // MARK: лог

    private func startLogPolling() {
        logTimer?.invalidate()
        logTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshStatus()
            }
        }
    }

    private func refreshStatus() {
        refreshLogTail()
        if running, let last = logTail.last {
            statusText = "iter \(rh_current_iter()): \(last.prefix(90))"
        }
    }

    private func refreshLogTail() {
        let path = (documentsDir as NSString).appendingPathComponent("race_log.txt")
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let lines = text.split(separator: "\n")
        logTail = Array(lines.suffix(24).map(String.init))
        if !running {
            logTimer?.invalidate()
            logTimer = nil
        }
    }
}

// MARK: - параметры прогона

struct RaceConfig {
    let phase: String
    let iters: Int
    let delayMin: Int, delayMax: Int, delayStep: Int
    let holdMs: Int
    let storm: Int
    let regSpam: Int
    let postCloseUs: Int
    let lockDuring: Int
    let probe: Bool

    var rhPhase: rh_phase_t {
        switch phase {
        case "inflight":   return RH_PHASE_INFLIGHT
        case "postclose":  return RH_PHASE_POSTCLOSE
        default:           return RH_PHASE_BOTH
        }
    }
}

// MARK: - UI

struct RaceHarnessView: View {
    @StateObject private var ctl = RaceHarnessController()

    @State private var phase = "both"
    @State private var iters = 500
    @State private var delayMin = 0
    @State private var delayMax = 2000
    @State private var delayStep = 50
    @State private var holdMs = 50
    @State private var storm = 2

    // Новые параметры (дефолты = безопасный одиночный прогон):
    @State private var regSpam = 1        // 1 = одна вставка; 0 = безлимитный спам
    @State private var postCloseUs = 700  // окно спама после close, мкс
    @State private var lockDuring = 0     // потоков Lock/Unlock во время close

    @State private var probe = false

    var body: some View {
        NavigationView {
            Form {
                Section("Сценарий") {
                    Picker("фаза", selection: $phase) {
                        Text("both (P1+P2)").tag("both")
                        Text("inflight (P1)").tag("inflight")
                        Text("postclose (P2)").tag("postclose")
                    }
                    Stepper("итераций: \(iters)", value: $iters, in: 10...100_000, step: 10)
                    Stepper("задержка от \(delayMin) мкс", value: $delayMin, in: 0...10_000, step: 10)
                    Stepper("задержка до \(delayMax) мкс", value: $delayMax, in: 0...100_000, step: 50)
                    Stepper("шаг \(delayStep) мкс", value: $delayStep, in: 0...5_000, step: 10)
                    Stepper("hold wake port: \(holdMs) мс", value: $holdMs, in: 0...5_000, step: 10)
                    Stepper("шторм Lock/Unlock: \(storm) потока", value: $storm, in: 0...8)
                    Toggle("только калибровка (--probe)", isOn: $probe)
                }

                // Совместимая форма Section (без footer-замыкания у строкового init):
                Section {
                    Stepper("reg-spam: \(regSpam == 0 ? "∞" : "\(regSpam)")",
                            value: $regSpam, in: 0...64)
                    Stepper("post-close: \(postCloseUs) мкс",
                            value: $postCloseUs, in: 0...5_000, step: 50)
                    Stepper("lock-during: \(lockDuring) потока",
                            value: $lockDuring, in: 0...8)
                    Text("reg-spam=0 — спам register во время close и ещё \(postCloseUs) мкс "
                       + "после него. lock-during — параллельные Lock/Unlock с начала итерации. "
                       + "Для 4/4-рецепта: inflight, reg-spam=0, post-close=700, lock-during=4.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                } header: {
                    Text("Рецепт гонки (GLM)")
                }

                Section {
                    Button(ctl.running ? "Стоп" : "Старт") {
                        if ctl.running {
                            ctl.stop()
                        } else {
                            ctl.start(phase: phase, iters: iters, delayMin: delayMin,
                                      delayMax: delayMax, delayStep: delayStep,
                                      holdMs: holdMs, storm: storm,
                                      regSpam: regSpam, postCloseUs: postCloseUs,
                                      lockDuring: lockDuring, probe: probe)
                        }
                    }
                    .foregroundColor(ctl.running ? .red : .green)

                    Button("Сбросить состояние (новый sweep)") { ctl.resetState() }

                    Text("После паники устройство само перезагрузится: запустите приложение "
                       + "и нажмите Старт — прогон продолжится с сохранённой итерации.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }

                Section("Статус") {
                    Text(ctl.statusText).font(.footnote.monospaced())
                }

                Section("Лог (race_log.txt)") {
                    ForEach(ctl.logTail.reversed(), id: \.self) { line in
                        Text(line).font(.system(size: 10, design: .monospaced))
                            .lineLimit(1).truncationMode(.head)
                    }
                }
            }
            .navigationTitle("IOSurface race")
        }
    }
}
