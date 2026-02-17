/**
 * TBC Utility: Governance Threshold Management
 * Purpose: Retrieve DAB-defined risk thresholds from Custom Metadata
 * without requiring code deployments for governance changes
 */
public class TBCGovernanceService {

    private static final Decimal DEFAULT_BIAS_TOLERANCE = 0.05;
    private static final Decimal DEFAULT_MAX_PROCESSING_RECORDS = 10000;
    private static final String SOURCE_CLASS = 'TBCGovernanceService';

    /**
     * Retrieves the current bias tolerance threshold
     * Returns: Decimal threshold value (e.g., 0.10 = 10% tolerance)
     */
    public static Decimal getBiasToleranceThreshold() {
        try {
            Governance_Setting__mdt setting = Governance_Setting__mdt.getInstance('AI_Risk_Rules');

            // Validate threshold exists and is within acceptable range
            if (setting == null ||
                setting.Bias_Tolerance_Threshold__c == null ||
                setting.Bias_Tolerance_Threshold__c < 0 ||
                setting.Bias_Tolerance_Threshold__c > 1) {
                throw new TBCException('Invalid bias tolerance threshold configuration');
            }
            return setting.Bias_Tolerance_Threshold__c;

        } catch (Exception e) {
            // Log the error to Compliance Shadow Record
            logComplianceEvent(
                'Configuration_Error',
                'Critical',
                'getBiasToleranceThreshold',
                'TBC CRITICAL: Governance settings not found - ' + e.getMessage()
            );
            System.debug(LoggingLevel.ERROR, 'TBC CRITICAL: Governance settings not found - ' + e.getMessage());
            // Return conservative default threshold
            return DEFAULT_BIAS_TOLERANCE;
        }
    }

    /**
     * Retrieves the maximum number of records allowed for batch processing
     * Returns: Decimal max record count
     */
    public static Decimal getMaxProcessingRecords() {
        try {
            Governance_Setting__mdt setting = Governance_Setting__mdt.getInstance('AI_Risk_Rules');

            if (setting == null || setting.Max_Processing_Records__c == null) {
                throw new TBCException('Max processing records configuration not found');
            }
            return setting.Max_Processing_Records__c;

        } catch (Exception e) {
            logComplianceEvent(
                'Configuration_Error',
                'Warning',
                'getMaxProcessingRecords',
                'Governance setting for max processing records not found - ' + e.getMessage()
            );
            System.debug(LoggingLevel.ERROR, 'TBC: Max processing records setting not found - ' + e.getMessage());
            return DEFAULT_MAX_PROCESSING_RECORDS;
        }
    }

    /**
     * Retrieves the risk level for the current governance configuration
     * Returns: String risk level (Low, Medium, High, Critical)
     */
    public static String getRiskLevel() {
        try {
            Governance_Setting__mdt setting = Governance_Setting__mdt.getInstance('AI_Risk_Rules');

            if (setting == null || String.isBlank(setting.Risk_Level__c)) {
                throw new TBCException('Risk level configuration not found');
            }
            return setting.Risk_Level__c;

        } catch (Exception e) {
            logComplianceEvent(
                'Configuration_Error',
                'Warning',
                'getRiskLevel',
                'Risk level setting not found - ' + e.getMessage()
            );
            System.debug(LoggingLevel.ERROR, 'TBC: Risk level setting not found - ' + e.getMessage());
            return 'High'; // Conservative default
        }
    }

    /**
     * Checks whether the governance settings are active
     * Returns: Boolean indicating if governance is enabled
     */
    public static Boolean isGovernanceActive() {
        try {
            Governance_Setting__mdt setting = Governance_Setting__mdt.getInstance('AI_Risk_Rules');

            if (setting == null) {
                return true; // Default to active for safety
            }
            return setting.Is_Active__c;

        } catch (Exception e) {
            logComplianceEvent(
                'Configuration_Error',
                'Warning',
                'isGovernanceActive',
                'Could not determine governance status - ' + e.getMessage()
            );
            return true; // Default to active for safety
        }
    }

    /**
     * Validates that a given bias score is within the acceptable threshold
     * @param biasScore The bias score to validate (0.0 to 1.0)
     * Returns: Boolean true if bias score is within tolerance
     */
    public static Boolean isBiasWithinTolerance(Decimal biasScore) {
        if (biasScore == null || biasScore < 0 || biasScore > 1) {
            logComplianceEvent(
                'Governance_Violation',
                'Error',
                'isBiasWithinTolerance',
                'Invalid bias score provided: ' + biasScore
            );
            return false;
        }

        Decimal threshold = getBiasToleranceThreshold();
        Boolean withinTolerance = biasScore <= threshold;

        if (!withinTolerance) {
            logComplianceEvent(
                'Bias_Threshold_Exceeded',
                'Critical',
                'isBiasWithinTolerance',
                'Bias score ' + biasScore + ' exceeds threshold ' + threshold
            );
        }

        return withinTolerance;
    }

    /**
     * Retrieves all active governance settings as a map
     * Returns: Map of setting DeveloperName to Governance_Setting__mdt record
     */
    public static Map<String, Governance_Setting__mdt> getAllActiveSettings() {
        Map<String, Governance_Setting__mdt> activeSettings = new Map<String, Governance_Setting__mdt>();
        try {
            Map<String, Governance_Setting__mdt> allSettings = Governance_Setting__mdt.getAll();
            for (String key : allSettings.keySet()) {
                Governance_Setting__mdt setting = allSettings.get(key);
                if (setting.Is_Active__c) {
                    activeSettings.put(key, setting);
                }
            }
        } catch (Exception e) {
            logComplianceEvent(
                'Configuration_Error',
                'Error',
                'getAllActiveSettings',
                'Failed to retrieve governance settings - ' + e.getMessage()
            );
            System.debug(LoggingLevel.ERROR, 'TBC: Failed to retrieve all governance settings - ' + e.getMessage());
        }
        return activeSettings;
    }

    /**
     * Logs a compliance event to the Compliance_Shadow_Record__c object
     * @param eventType The type of compliance event
     * @param severity The severity level
     * @param sourceMethod The method that generated the event
     * @param message The detailed error/event message
     */
    public static void logComplianceEvent(String eventType, String severity, String sourceMethod, String message) {
        try {
            Compliance_Shadow_Record__c shadowRecord = new Compliance_Shadow_Record__c(
                Event_Type__c = eventType,
                Severity__c = severity,
                Source_Class__c = SOURCE_CLASS,
                Source_Method__c = sourceMethod,
                Error_Message__c = message,
                Event_Timestamp__c = Datetime.now(),
                Resolved__c = false
            );
            insert shadowRecord;
        } catch (Exception e) {
            // Last resort: log to debug if shadow record insert fails
            System.debug(LoggingLevel.ERROR,
                'TBC CRITICAL: Failed to create compliance shadow record - ' +
                'Event: ' + eventType + ', Severity: ' + severity +
                ', Message: ' + message + ', Insert Error: ' + e.getMessage()
            );
        }
    }
}
