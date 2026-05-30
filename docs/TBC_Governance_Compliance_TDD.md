# TBC Governance & Compliance Framework — Technical Design Document

**Version:** 1.0
**Date:** 2026-05-30
**Author:** Bhumika Udani
**Status:** Implemented
**Branch:** `claude/governance-compliance-setup-SP4k3`

---

## 1. Executive Summary

The TBC (Trust, Bias, Compliance) Governance & Compliance Framework is a Salesforce-native solution that provides configurable governance threshold management, data classification enforcement, and compliance audit logging. It is designed so that the Data Advisory Board (DAB) can adjust AI risk rules and data handling policies through Custom Metadata — without requiring code deployments.

---

## 2. Problem Statement

Organizations leveraging AI-driven operations within Salesforce face three core challenges:

1. **Governance Rigidity** — Risk thresholds (e.g., bias tolerance) are hard-coded, requiring full deployment cycles to adjust.
2. **Data Classification Gaps** — No centralized, metadata-driven mechanism to enforce field-level sensitivity, masking, and encryption policies.
3. **Compliance Blind Spots** — Governance violations and data security events are logged inconsistently (debug logs only), making audit trails unreliable.

---

## 3. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        APEX SERVICE LAYER                       │
│                                                                 │
│  ┌─────────────────────────┐   ┌─────────────────────────────┐  │
│  │  TBCGovernanceService   │   │  TBCDataSecurityService     │  │
│  │                         │   │                             │  │
│  │  • getBiasTolerance()   │   │  • getClassification()      │  │
│  │  • getMaxProcessing()   │   │  • requiresEncryption()     │  │
│  │  • getRiskLevel()       │   │  • requiresMasking()        │  │
│  │  • isGovernanceActive() │   │  • maskValue()              │  │
│  │  • isBiasWithinTol()    │   │  • validateEncryption()     │  │
│  │  • logComplianceEvent() │   │  • getSensitiveFields()     │  │
│  │  • getAllActiveSettings()│   │  • logDataAccess()          │  │
│  └────────────┬────────────┘   └──────────────┬──────────────┘  │
│               │                               │                 │
│               │         ┌─────────────┐       │                 │
│               │         │TBCException │       │                 │
│               │         └─────────────┘       │                 │
│               │                               │                 │
├───────────────┼───────────────────────────────┼─────────────────┤
│               ▼           METADATA LAYER      ▼                 │
│                                                                 │
│  ┌─────────────────────────┐   ┌─────────────────────────────┐  │
│  │ Governance_Setting__mdt │   │ Data_Classification__mdt    │  │
│  │                         │   │                             │  │
│  │ • Bias_Tolerance_       │   │ • Sensitivity_Level__c      │  │
│  │   Threshold__c          │   │ • Object_API_Name__c        │  │
│  │ • Risk_Level__c         │   │ • Field_API_Name__c         │  │
│  │ • Max_Processing_       │   │ • Requires_Encryption__c    │  │
│  │   Records__c            │   │ • Requires_Masking__c       │  │
│  │ • Is_Active__c          │   │ • Is_Active__c              │  │
│  │ • Description__c        │   │                             │  │
│  └─────────────────────────┘   └─────────────────────────────┘  │
│                                                                 │
├─────────────────────────────────────────────────────────────────┤
│                        AUDIT LAYER                              │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │            Compliance_Shadow_Record__c                    │   │
│  │                                                           │   │
│  │  • Event_Type__c        • Source_Class__c                 │   │
│  │  • Severity__c          • Source_Method__c                │   │
│  │  • Error_Message__c     • Related_Record_Id__c            │   │
│  │  • Event_Timestamp__c   • Resolved__c                     │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

### Layer Responsibilities

| Layer | Purpose | Deployment Required for Changes? |
|-------|---------|----------------------------------|
| **Apex Service Layer** | Business logic, validation, masking algorithms | Yes |
| **Metadata Layer** | Governance thresholds, classification rules | No (admin-configurable) |
| **Audit Layer** | Compliance event logging, violation tracking | No (data, not config) |

---

## 4. Data Model

### 4.1 Governance_Setting__mdt (Custom Metadata Type)

**Purpose:** Stores DAB-defined governance thresholds and AI risk rules.

| Field API Name | Type | Description | Example Value |
|----------------|------|-------------|---------------|
| `DeveloperName` | Text (built-in) | Unique identifier for the setting | `AI_Risk_Rules` |
| `Bias_Tolerance_Threshold__c` | Number(5,4) | Max acceptable bias (0.0–1.0) | `0.10` |
| `Risk_Level__c` | Picklist | Risk classification | `High` |
| `Max_Processing_Records__c` | Number(10,0) | Batch processing limit | `10000` |
| `Is_Active__c` | Checkbox | Whether this setting is enforced | `true` |
| `Description__c` | Text(255) | Human-readable purpose | `Default AI risk rules` |

**Field Manageability:** DeveloperControlled — values are set by admins/developers and deployed or edited in Setup.

**Default Record:** `AI_Risk_Rules` — ships with the package as the baseline governance configuration.

---

### 4.2 Data_Classification__mdt (Custom Metadata Type)

**Purpose:** Defines field-level data sensitivity and handling policies per object/field combination.

| Field API Name | Type | Description | Example Value |
|----------------|------|-------------|---------------|
| `DeveloperName` | Text (built-in) | Unique identifier | `Account_SSN` |
| `Sensitivity_Level__c` | Picklist | Public / Internal / Confidential / Restricted | `Restricted` |
| `Object_API_Name__c` | Text(255) | Target Salesforce object | `Account` |
| `Field_API_Name__c` | Text(255) | Target field (blank = entire object) | `SSN__c` |
| `Requires_Encryption__c` | Checkbox | Must be Shield-encrypted | `true` |
| `Requires_Masking__c` | Checkbox | Must be masked in UI | `true` |
| `Is_Active__c` | Checkbox | Whether this rule is active | `true` |

**Default Records:**

| DeveloperName | Object | Field | Sensitivity | Encrypted | Masked |
|---------------|--------|-------|-------------|-----------|--------|
| `Account_SSN` | Account | SSN__c | Restricted | Yes | Yes |
| `Contact_Email` | Contact | Email | Confidential | No | Yes |

---

### 4.3 Compliance_Shadow_Record__c (Custom Object)

**Purpose:** Immutable audit log for governance violations, data security events, and compliance errors.

| Field API Name | Type | Required | Description |
|----------------|------|----------|-------------|
| `Name` | AutoNumber | Auto | Format: `CSR-{0000}` |
| `Event_Type__c` | Picklist | Yes | Governance_Violation, Bias_Threshold_Exceeded, Data_Security_Event, Configuration_Error, Classification_Change, Audit_Log |
| `Severity__c` | Picklist | Yes | Info, Warning, Error, Critical |
| `Error_Message__c` | Long Text(32768) | No | Full event details |
| `Source_Class__c` | Text(255) | No | Originating Apex class |
| `Source_Method__c` | Text(255) | No | Originating method |
| `Related_Record_Id__c` | Text(18) | No | Associated record ID |
| `Event_Timestamp__c` | DateTime | Yes | Exact event time |
| `Resolved__c` | Checkbox | No | Whether the event has been reviewed |

**Security Model:**
- Sharing Model: **Private** — only compliance officers and admins see records by default
- History Tracking: **Enabled** — all field changes are auditable
- Reports: **Enabled** — supports compliance dashboards

---

## 5. Apex Class Design

### 5.1 TBCException

```
TBCException extends Exception
```

A dedicated exception type for the TBC framework. Enables callers to distinguish TBC governance failures from general platform exceptions in try/catch blocks.

---

### 5.2 TBCGovernanceService

**Design Pattern:** Static utility class (no state, all methods are `public static`).

**Data Access Pattern:** Uses `CustomMetadataType.getInstance()` and `CustomMetadataType.getAll()` — these are **free of SOQL limits** since custom metadata is cached in the application server.

#### Method Catalog

| Method | Returns | Fallback Default | Description |
|--------|---------|-------------------|-------------|
| `getBiasToleranceThreshold()` | `Decimal` | `0.05` (5%) | Retrieves bias tolerance; validates 0–1 range |
| `getMaxProcessingRecords()` | `Decimal` | `10000` | Retrieves batch processing cap |
| `getRiskLevel()` | `String` | `'High'` | Retrieves risk classification |
| `isGovernanceActive()` | `Boolean` | `true` | Checks if governance is enabled |
| `isBiasWithinTolerance(Decimal)` | `Boolean` | N/A | Validates a score against threshold; logs violations |
| `getAllActiveSettings()` | `Map<String, Governance_Setting__mdt>` | Empty map | Returns all active settings keyed by DeveloperName |
| `logComplianceEvent(...)` | `void` | N/A | Inserts a Compliance_Shadow_Record__c |

#### Error Handling Strategy

```
┌──────────────────────────────┐
│  Retrieve Custom Metadata    │
└──────────┬───────────────────┘
           │
           ▼
┌──────────────────────────────┐     ┌────────────────────────┐
│  Validate value exists and   │────▶│  Throw TBCException    │
│  is within acceptable range  │ No  │  (caught by outer      │
└──────────┬───────────────────┘     │   catch block)         │
           │ Yes                     └────────────────────────┘
           ▼
┌──────────────────────────────┐
│  Return validated value      │
└──────────────────────────────┘

  If any exception occurs:
  1. Log to Compliance_Shadow_Record__c
  2. Log to System.debug (ERROR level)
  3. Return conservative default value
```

**Key Design Decision:** Methods never throw exceptions to callers. They log the failure and return a **conservative default** (strictest reasonable value) so that governance remains enforced even when configuration is missing.

---

### 5.3 TBCDataSecurityService

**Design Pattern:** Static utility class that delegates audit logging to `TBCGovernanceService.logComplianceEvent()`.

#### Method Catalog

| Method | Returns | Description |
|--------|---------|-------------|
| `getClassification(String obj, String field)` | `Data_Classification__mdt` | Finds classification by object+field |
| `getClassificationsForObject(String obj)` | `List<Data_Classification__mdt>` | All active rules for an object |
| `requiresEncryption(String obj, String field)` | `Boolean` | Encryption requirement check |
| `requiresMasking(String obj, String field)` | `Boolean` | Masking requirement check |
| `getSensitivityLevel(String obj, String field)` | `String` | Returns sensitivity level (default: `'Public'`) |
| `maskValue(String value, String level)` | `String` | Applies masking per sensitivity level |
| `validateEncryptionCompliance(String obj, List<SObject>)` | `List<String>` | Finds unencrypted fields that should be encrypted |
| `getSensitiveFields(String obj)` | `Set<String>` | All Restricted/Confidential fields for an object |
| `logDataAccess(String obj, String field, Id recordId)` | `void` | Audit logs access to sensitive data |

#### Masking Algorithm

| Sensitivity Level | Input | Output | Rule |
|-------------------|-------|--------|------|
| **Restricted** | `123-45-6789` | `********` | Full mask |
| **Confidential** | `john@example.com` | `****.com` | Last 4 chars visible |
| **Internal** | `John Smith` | `J*********h` | First and last char visible |
| **Public** | `Acme Corp` | `Acme Corp` | No masking |

---

## 6. Integration Points

### 6.1 How Consuming Code Uses This Framework

```apex
// Example: AI processing pipeline checks bias before proceeding
public class AIProcessingService {

    public void processRecords(List<Account> accounts) {
        // 1. Check if governance is active
        if (!TBCGovernanceService.isGovernanceActive()) {
            return;
        }

        // 2. Validate batch size against governance limits
        Decimal maxRecords = TBCGovernanceService.getMaxProcessingRecords();
        if (accounts.size() > maxRecords) {
            TBCGovernanceService.logComplianceEvent(
                'Governance_Violation', 'Error', 'processRecords',
                'Batch size ' + accounts.size() + ' exceeds limit ' + maxRecords
            );
            return;
        }

        // 3. Check bias score from AI model output
        Decimal biasScore = calculateBiasScore(accounts);
        if (!TBCGovernanceService.isBiasWithinTolerance(biasScore)) {
            // Violation already logged by isBiasWithinTolerance
            return;
        }

        // 4. Mask sensitive fields before external API call
        Set<String> sensitiveFields =
            TBCDataSecurityService.getSensitiveFields('Account');
        // ... apply masking to outbound payloads
    }
}
```

### 6.2 Admin Workflow (No Code Deployment)

1. Navigate to **Setup → Custom Metadata Types → Governance Setting → Manage Records**
2. Edit `AI_Risk_Rules` record
3. Change `Bias_Tolerance_Threshold__c` from `0.10` to `0.15`
4. Save — change takes effect immediately, no deployment needed

---

## 7. Security Considerations

| Concern | Mitigation |
|---------|------------|
| **Shadow Record visibility** | Sharing model is `Private`; only users with explicit access see compliance logs |
| **Metadata tampering** | Custom Metadata fields use `DeveloperControlled` manageability; changes require admin access and are tracked in Setup Audit Trail |
| **Sensitive data in logs** | `Error_Message__c` should never contain raw PII; masking is applied before logging |
| **DML in error handlers** | `logComplianceEvent` has its own try/catch; if the insert fails, it falls back to `System.debug` — the original operation is not affected |
| **Governor limits** | Custom Metadata access does not consume SOQL queries; shadow record inserts are single-row DML |

---

## 8. Governor Limit Analysis

| Operation | Limit Consumed | Notes |
|-----------|---------------|-------|
| `Governance_Setting__mdt.getInstance()` | **0 SOQL** | Cached by platform |
| `Data_Classification__mdt.getAll()` | **0 SOQL** | Cached by platform |
| `Schema.getGlobalDescribe()` | **0 SOQL** | Describe call, not a query |
| `insert Compliance_Shadow_Record__c` | **1 DML row** | Per compliance event |

---

## 9. Testing Strategy

| Test Scenario | Assertion |
|---------------|-----------|
| Valid `AI_Risk_Rules` record exists | `getBiasToleranceThreshold()` returns configured value |
| Missing metadata record | Returns conservative default (0.05); shadow record created with `Configuration_Error` |
| Bias score within tolerance | `isBiasWithinTolerance(0.05)` returns `true`; no shadow record |
| Bias score exceeds tolerance | `isBiasWithinTolerance(0.50)` returns `false`; shadow record with `Bias_Threshold_Exceeded` |
| Invalid bias score (null, negative, >1) | Returns `false`; shadow record with `Governance_Violation` |
| Classification lookup hit | `getClassification('Account', 'SSN__c')` returns Restricted classification |
| Classification lookup miss | `getClassification('Account', 'Name')` returns `null` |
| Masking — Restricted | `maskValue('123-45-6789', 'Restricted')` → `********` |
| Masking — Confidential | `maskValue('john@example.com', 'Confidential')` → `****.com` |
| Masking — Public | `maskValue('Acme', 'Public')` → `Acme` |
| Encryption compliance violation | `validateEncryptionCompliance()` returns violating field names and logs `Critical` event |

---

## 10. Deployment Checklist

- [ ] Deploy Custom Metadata Types (`Governance_Setting__mdt`, `Data_Classification__mdt`)
- [ ] Deploy Custom Object (`Compliance_Shadow_Record__c`) with all fields
- [ ] Deploy Apex Classes (`TBCException`, `TBCGovernanceService`, `TBCDataSecurityService`)
- [ ] Deploy default Custom Metadata Records (`AI_Risk_Rules`, `Account_SSN`, `Contact_Email`)
- [ ] Assign `Compliance_Shadow_Record__c` object permissions to Compliance Officer profile/permission set
- [ ] Verify `AI_Risk_Rules` metadata record values in target org
- [ ] Run all Apex tests in target org
- [ ] Build compliance dashboard on `Compliance_Shadow_Record__c` (optional)

---

## 11. File Inventory

```
force-app/main/default/
├── classes/
│   ├── TBCException.cls
│   ├── TBCException.cls-meta.xml
│   ├── TBCGovernanceService.cls
│   ├── TBCGovernanceService.cls-meta.xml
│   ├── TBCDataSecurityService.cls
│   └── TBCDataSecurityService.cls-meta.xml
├── customMetadata/
│   ├── Governance_Setting.AI_Risk_Rules.md-meta.xml
│   ├── Data_Classification.Account_SSN.md-meta.xml
│   └── Data_Classification.Contact_Email.md-meta.xml
└── objects/
    ├── Governance_Setting__mdt/
    │   ├── Governance_Setting__mdt.object-meta.xml
    │   └── fields/
    │       ├── Bias_Tolerance_Threshold__c.field-meta.xml
    │       ├── Risk_Level__c.field-meta.xml
    │       ├── Max_Processing_Records__c.field-meta.xml
    │       ├── Is_Active__c.field-meta.xml
    │       └── Description__c.field-meta.xml
    ├── Data_Classification__mdt/
    │   ├── Data_Classification__mdt.object-meta.xml
    │   └── fields/
    │       ├── Sensitivity_Level__c.field-meta.xml
    │       ├── Object_API_Name__c.field-meta.xml
    │       ├── Field_API_Name__c.field-meta.xml
    │       ├── Requires_Encryption__c.field-meta.xml
    │       ├── Requires_Masking__c.field-meta.xml
    │       └── Is_Active__c.field-meta.xml
    └── Compliance_Shadow_Record__c/
        ├── Compliance_Shadow_Record__c.object-meta.xml
        └── fields/
            ├── Event_Type__c.field-meta.xml
            ├── Severity__c.field-meta.xml
            ├── Error_Message__c.field-meta.xml
            ├── Source_Class__c.field-meta.xml
            ├── Source_Method__c.field-meta.xml
            ├── Related_Record_Id__c.field-meta.xml
            ├── Event_Timestamp__c.field-meta.xml
            └── Resolved__c.field-meta.xml
```

---

## 12. Future Considerations

| Enhancement | Description | Priority |
|-------------|-------------|----------|
| **Test classes** | Add `TBCGovernanceServiceTest` and `TBCDataSecurityServiceTest` with ≥90% coverage | High |
| **Platform Events** | Publish `Compliance_Event__e` for real-time monitoring instead of / in addition to shadow records | Medium |
| **Async logging** | Use `Queueable` for shadow record inserts to avoid consuming synchronous DML limits in high-volume contexts | Medium |
| **LWC Dashboard** | Lightning Web Component for real-time compliance monitoring | Low |
| **Retention policy** | Scheduled batch to archive/purge resolved shadow records older than N days | Low |
