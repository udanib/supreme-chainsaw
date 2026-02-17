/**
 * TBC Utility: Data Security & Classification Service
 * Purpose: Enforce data classification policies defined in Custom Metadata,
 * providing field-level security checks, data masking, and encryption
 * validation without requiring code deployments for policy changes.
 */
public class TBCDataSecurityService {

    private static final String SOURCE_CLASS = 'TBCDataSecurityService';

    /**
     * Retrieves the data classification for a specific object and field
     * @param objectApiName The API name of the Salesforce object
     * @param fieldApiName The API name of the field
     * Returns: Data_Classification__mdt record or null if not found
     */
    public static Data_Classification__mdt getClassification(String objectApiName, String fieldApiName) {
        try {
            Map<String, Data_Classification__mdt> allClassifications = Data_Classification__mdt.getAll();

            for (Data_Classification__mdt classification : allClassifications.values()) {
                if (classification.Is_Active__c &&
                    classification.Object_API_Name__c == objectApiName &&
                    classification.Field_API_Name__c == fieldApiName) {
                    return classification;
                }
            }
            return null;

        } catch (Exception e) {
            TBCGovernanceService.logComplianceEvent(
                'Data_Security_Event',
                'Error',
                'getClassification',
                'Failed to retrieve classification for ' + objectApiName + '.' + fieldApiName + ' - ' + e.getMessage()
            );
            return null;
        }
    }

    /**
     * Retrieves all active classifications for a given object
     * @param objectApiName The API name of the Salesforce object
     * Returns: List of active Data_Classification__mdt records for the object
     */
    public static List<Data_Classification__mdt> getClassificationsForObject(String objectApiName) {
        List<Data_Classification__mdt> objectClassifications = new List<Data_Classification__mdt>();
        try {
            Map<String, Data_Classification__mdt> allClassifications = Data_Classification__mdt.getAll();

            for (Data_Classification__mdt classification : allClassifications.values()) {
                if (classification.Is_Active__c &&
                    classification.Object_API_Name__c == objectApiName) {
                    objectClassifications.add(classification);
                }
            }
        } catch (Exception e) {
            TBCGovernanceService.logComplianceEvent(
                'Data_Security_Event',
                'Error',
                'getClassificationsForObject',
                'Failed to retrieve classifications for ' + objectApiName + ' - ' + e.getMessage()
            );
        }
        return objectClassifications;
    }

    /**
     * Checks if a specific field requires encryption based on its classification
     * @param objectApiName The API name of the Salesforce object
     * @param fieldApiName The API name of the field
     * Returns: Boolean true if the field requires encryption
     */
    public static Boolean requiresEncryption(String objectApiName, String fieldApiName) {
        Data_Classification__mdt classification = getClassification(objectApiName, fieldApiName);
        if (classification == null) {
            return false;
        }
        return classification.Requires_Encryption__c;
    }

    /**
     * Checks if a specific field requires masking in UI display
     * @param objectApiName The API name of the Salesforce object
     * @param fieldApiName The API name of the field
     * Returns: Boolean true if the field requires masking
     */
    public static Boolean requiresMasking(String objectApiName, String fieldApiName) {
        Data_Classification__mdt classification = getClassification(objectApiName, fieldApiName);
        if (classification == null) {
            return false;
        }
        return classification.Requires_Masking__c;
    }

    /**
     * Returns the sensitivity level for a given object/field combination
     * @param objectApiName The API name of the Salesforce object
     * @param fieldApiName The API name of the field
     * Returns: String sensitivity level or 'Public' as default
     */
    public static String getSensitivityLevel(String objectApiName, String fieldApiName) {
        Data_Classification__mdt classification = getClassification(objectApiName, fieldApiName);
        if (classification == null) {
            return 'Public';
        }
        return classification.Sensitivity_Level__c;
    }

    /**
     * Masks a string value based on sensitivity level
     * @param value The original string value to mask
     * @param sensitivityLevel The sensitivity level determining masking behavior
     * Returns: Masked string value
     */
    public static String maskValue(String value, String sensitivityLevel) {
        if (String.isBlank(value)) {
            return value;
        }

        if (sensitivityLevel == 'Restricted') {
            return '********';
        } else if (sensitivityLevel == 'Confidential') {
            if (value.length() <= 4) {
                return '****';
            }
            return '****' + value.substring(value.length() - 4);
        } else if (sensitivityLevel == 'Internal') {
            if (value.length() <= 2) {
                return '**';
            }
            return value.substring(0, 1) + '*'.repeat(value.length() - 2) + value.substring(value.length() - 1);
        }
        // Public data - no masking
        return value;
    }

    /**
     * Validates that fields requiring encryption on an SObject are actually encrypted
     * Logs compliance events for any violations found
     * @param objectApiName The API name of the object to validate
     * @param records The list of SObject records to validate
     * Returns: List of field API names that are in violation
     */
    public static List<String> validateEncryptionCompliance(String objectApiName, List<SObject> records) {
        List<String> violations = new List<String>();
        List<Data_Classification__mdt> classifications = getClassificationsForObject(objectApiName);

        for (Data_Classification__mdt classification : classifications) {
            if (classification.Requires_Encryption__c && String.isNotBlank(classification.Field_API_Name__c)) {
                // Check if the field exists in the describe and has encryption enabled
                Schema.SObjectType sObjectType = Schema.getGlobalDescribe().get(objectApiName);
                if (sObjectType != null) {
                    Schema.DescribeFieldResult fieldDescribe = sObjectType.getDescribe()
                        .fields.getMap()
                        .get(classification.Field_API_Name__c)
                        ?.getDescribe();

                    if (fieldDescribe != null && !fieldDescribe.isEncrypted()) {
                        violations.add(classification.Field_API_Name__c);
                        TBCGovernanceService.logComplianceEvent(
                            'Data_Security_Event',
                            'Critical',
                            'validateEncryptionCompliance',
                            'Field ' + objectApiName + '.' + classification.Field_API_Name__c +
                            ' requires encryption per classification but is not encrypted'
                        );
                    }
                }
            }
        }
        return violations;
    }

    /**
     * Retrieves all fields classified as Restricted or Confidential for an object
     * Useful for bulk operations to know which fields need special handling
     * @param objectApiName The API name of the Salesforce object
     * Returns: Set of field API names that are sensitive
     */
    public static Set<String> getSensitiveFields(String objectApiName) {
        Set<String> sensitiveFields = new Set<String>();
        List<Data_Classification__mdt> classifications = getClassificationsForObject(objectApiName);

        for (Data_Classification__mdt classification : classifications) {
            if (String.isNotBlank(classification.Field_API_Name__c) &&
                (classification.Sensitivity_Level__c == 'Restricted' ||
                 classification.Sensitivity_Level__c == 'Confidential')) {
                sensitiveFields.add(classification.Field_API_Name__c);
            }
        }
        return sensitiveFields;
    }

    /**
     * Logs a data access event for audit purposes
     * @param objectApiName The object being accessed
     * @param fieldApiName The field being accessed
     * @param relatedRecordId The ID of the record being accessed
     */
    public static void logDataAccess(String objectApiName, String fieldApiName, Id relatedRecordId) {
        String sensitivityLevel = getSensitivityLevel(objectApiName, fieldApiName);

        if (sensitivityLevel == 'Restricted' || sensitivityLevel == 'Confidential') {
            TBCGovernanceService.logComplianceEvent(
                'Audit_Log',
                'Info',
                'logDataAccess',
                'Sensitive data accessed: ' + objectApiName + '.' + fieldApiName +
                ' (Level: ' + sensitivityLevel + ', Record: ' + relatedRecordId + ')'
            );
        }
    }
}
