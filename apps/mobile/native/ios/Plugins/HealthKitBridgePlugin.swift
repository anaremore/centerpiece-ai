// Read-only HealthKit shim behind `NativeHealthKitPlugin` (apps/mobile/src/bootstrap.ts).
//
// Emits exactly the `HealthKitSample` shapes of packages/mobile-bridge/src/healthBridge.ts:
//   { type: "steps", uuid, startDate, endDate, count }
//   { type: "sleep", uuid, startDate, endDate, value: "inBed" | "asleepUnspecified" | ... }
//   { type: "resting_heart_rate", uuid, startDate, endDate, bpm }
//   { type: "workout", uuid, startDate, endDate, totalEnergyBurned?, totalDistance? }
// Dates are epoch milliseconds. Range checks and ids are done in TypeScript.
//
// Reads only (`toShare: []`). One type per call, samples ending at or after `since`, oldest first,
// at most `maxSamples` per call so a long backlog is read over several syncs. Nothing is logged.
// Needs the HealthKit capability and `NSHealthShareUsageDescription` in Info.plist.

import Capacitor
import Foundation
import HealthKit

@objc(HealthKitBridgePlugin)
public class HealthKitBridgePlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "HealthKitBridgePlugin"
    public let jsName = "HealthKitBridge"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "querySamples", returnType: CAPPluginReturnPromise),
    ]

    static let maxSamples = 2000
    private let store = HKHealthStore()

    private static var readTypes: Set<HKObjectType> {
        var types: Set<HKObjectType> = [HKObjectType.workoutType()]
        if let steps = HKObjectType.quantityType(forIdentifier: .stepCount) { types.insert(steps) }
        if let rhr = HKObjectType.quantityType(forIdentifier: .restingHeartRate) { types.insert(rhr) }
        if let sleep = HKObjectType.categoryType(forIdentifier: .sleepAnalysis) { types.insert(sleep) }
        return types
    }

    @objc func isAvailable(_ call: CAPPluginCall) {
        call.resolve(["available": HKHealthStore.isHealthDataAvailable()])
    }

    @objc func querySamples(_ call: CAPPluginCall) {
        guard HKHealthStore.isHealthDataAvailable() else { return call.reject("unavailable") }
        guard let type = call.getString("type"), let sampleType = HealthKitBridgePlugin.sampleType(for: type) else {
            return call.reject("invalid")
        }
        guard let since = call.getDouble("since"), since.isFinite, since >= 0 else { return call.reject("invalid") }

        // Read-only authorization. HealthKit does not say whether read access was granted; a
        // denied type simply returns no samples.
        store.requestAuthorization(toShare: [], read: HealthKitBridgePlugin.readTypes) { ok, _ in
            guard ok else { return call.reject("unavailable") }
            let start = Date(timeIntervalSince1970: since / 1000)
            let predicate = HKQuery.predicateForSamples(withStart: start, end: nil, options: [])
            let sort = NSSortDescriptor(key: HKSampleSortIdentifierEndDate, ascending: true)
            let query = HKSampleQuery(
                sampleType: sampleType,
                predicate: predicate,
                limit: HealthKitBridgePlugin.maxSamples,
                sortDescriptors: [sort]
            ) { _, results, error in
                guard error == nil else { return call.reject("unavailable") }
                let samples = (results ?? []).compactMap { HealthKitBridgePlugin.encode(type: type, sample: $0) }
                call.resolve(["samples": samples])
            }
            self.store.execute(query)
        }
    }

    private static func sampleType(for type: String) -> HKSampleType? {
        switch type {
        case "steps": return HKObjectType.quantityType(forIdentifier: .stepCount)
        case "resting_heart_rate": return HKObjectType.quantityType(forIdentifier: .restingHeartRate)
        case "sleep": return HKObjectType.categoryType(forIdentifier: .sleepAnalysis)
        case "workout": return HKObjectType.workoutType()
        default: return nil
        }
    }

    private static func millis(_ date: Date) -> Double {
        return (date.timeIntervalSince1970 * 1000).rounded()
    }

    private static func sleepValueName(_ raw: Int) -> String? {
        switch raw {
        case HKCategoryValueSleepAnalysis.inBed.rawValue: return "inBed"
        case HKCategoryValueSleepAnalysis.asleepUnspecified.rawValue: return "asleepUnspecified"
        case HKCategoryValueSleepAnalysis.awake.rawValue: return "awake"
        case HKCategoryValueSleepAnalysis.asleepCore.rawValue: return "asleepCore"
        case HKCategoryValueSleepAnalysis.asleepDeep.rawValue: return "asleepDeep"
        case HKCategoryValueSleepAnalysis.asleepREM.rawValue: return "asleepREM"
        default: return nil
        }
    }

    private static func encode(type: String, sample: HKSample) -> [String: Any]? {
        var out: [String: Any] = [
            "type": type,
            "uuid": sample.uuid.uuidString,
            "startDate": millis(sample.startDate),
            "endDate": millis(sample.endDate),
        ]
        switch type {
        case "steps":
            guard let q = sample as? HKQuantitySample else { return nil }
            out["count"] = q.quantity.doubleValue(for: .count())
        case "resting_heart_rate":
            guard let q = sample as? HKQuantitySample else { return nil }
            out["bpm"] = q.quantity.doubleValue(for: HKUnit.count().unitDivided(by: .minute()))
        case "sleep":
            guard let c = sample as? HKCategorySample, let name = sleepValueName(c.value) else { return nil }
            out["value"] = name
        case "workout":
            guard let w = sample as? HKWorkout else { return nil }
            if let energyType = HKQuantityType.quantityType(forIdentifier: .activeEnergyBurned),
               let energy = w.statistics(for: energyType)?.sumQuantity() {
                out["totalEnergyBurned"] = energy.doubleValue(for: .kilocalorie())
            }
            if let distance = w.totalDistance {
                out["totalDistance"] = distance.doubleValue(for: .meter())
            }
        default:
            return nil
        }
        return out
    }
}
