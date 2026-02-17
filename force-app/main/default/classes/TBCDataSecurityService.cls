/**
 * TBC Data Security Service: Field-Level Trust Boundary Enforcement
 * Purpose: Validate data access permissions before processing sensitive fields
 *
 * Architectural Note: Before any sensitive PII field (e.g., encrypted policy number)
 * is accessed or sent to an LLM, the architect mandates an Apex check to enforce
 * Field-Level Security (FLS). This service acts as a trust boundary gate — no
 * sensitive data should cross into an external system or AI context without passing
 * through these checks first.
 *
 * CMDT Dependency: Data_Classification__mdt
 *   - DeveloperName          : matches the field API name (e.g., PolicyNumber__c)
 *   - Sensitivity_Level__c   : PII classification tier (e.g., 'High', 'Medium', 'Low')
 *   - Requires_Encryption__c : whether the field value must be encrypted at rest
 *   - LLM_Transmit_Allowed__c: whether the field may be sent to an LLM context
 */
public class TBCDataSecurityService {

    /**
     * Checks if current user context can access a sensitive field.
     * Validates both FLS permissions and CMDT-driven data classification policy.
     *
     * @param policyField    The SObjectField token for the sensitive field to check
     * @param operationType  The operation being performed: 'READ', 'UPDATE', or 'CREATE'
     * @return True if access is granted, False if denied (after logging the violation)
     */
    public static Boolean checkPolicyDataTBC(
        Schema.SObjectField policyField,
        String operationType
    ) {
        Schema.DescribeFieldResult fieldDescribe = policyField.getDescribe();
        String fieldName = fieldDescribe.getName();
        Boolean hasAccess = false;

        // --- Step 1: Standard FLS check via Schema.DescribeFieldResult ---
        switch on operationType.toUpperCase() {
            when 'READ' {
                hasAccess = fieldDescribe.isAccessible();
            }
            when 'UPDATE' {
                hasAccess = fieldDescribe.isUpdateable();
            }
            when 'CREATE' {
                hasAccess = fieldDescribe.isCreateable();
            }
        }

        if (!hasAccess) {
            System.debug(
                LoggingLevel.ERROR,
                'TBC VIOLATION: Unauthorized ' + operationType + ' access on PII field ' +
                fieldName
            );
            logSecurityViolationAsync(fieldName, operationType, UserInfo.getUserId());
            return false;
        }

        // --- Step 2: CMDT policy gate — single-record cached lookup, no SOQL consumed ---
        Data_Classification__mdt classification =
            Data_Classification__mdt.getInstance(fieldName);

        if (classification != null) {
            // Block LLM-bound transmissions for fields that are not approved
            if (operationType.equalsIgnoreCase('READ')
                && classification.LLM_Transmit_Allowed__c == false) {
                System.debug(
                    LoggingLevel.ERROR,
                    'TBC VIOLATION: LLM transmit blocked for field ' + fieldName +
                    ' (Sensitivity: ' + classification.Sensitivity_Level__c + ')'
                );
                logSecurityViolationAsync(fieldName, 'LLM_TRANSMIT_BLOCKED', UserInfo.getUserId());
                return false;
            }
        }

        return true;
    }

    /**
     * Asynchronous compliance logging — @future methods accept only primitives.
     * Persists a Security_Audit_Log__c record outside the calling transaction.
     *
     * @param fieldName      The API name of the field that was denied access
     * @param operationType  The operation that was attempted
     * @param userId         The Id of the user who triggered the violation (passed as String)
     */
    @future
    private static void logSecurityViolationAsync(
        String fieldName,
        String operationType,
        String userId
    ) {
        try {
            Security_Audit_Log__c auditRecord = new Security_Audit_Log__c(
                Field_Name__c     = fieldName,
                Operation_Type__c = operationType,
                Violating_User__c = userId,
                Violation_Time__c = Datetime.now()
            );
            insert auditRecord;
        } catch (DmlException e) {
            System.debug(
                LoggingLevel.ERROR,
                'TBC Audit Log insert failed: ' + e.getMessage()
            );
        }
    }
}
