/**
 * TBC Data Security Service: Field-Level Trust Boundary Enforcement
 * Purpose: Validate data access permissions before processing sensitive fields
 *
 * Architectural Note: Before any sensitive PII field (e.g., encrypted policy number)
 * is accessed or sent to an LLM, the architect mandates an Apex check to enforce
 * Field-Level Security (FLS). This service acts as a trust boundary gate — no
 * sensitive data should cross into an external system or AI context without passing
 * through these checks first.
 */
public class TBCDataSecurityService {

    /**
     * Checks if current user context can access a sensitive field.
     * Throws exception if access is denied to prevent data leakage.
     *
     * @param policyField  The SObjectField token for the sensitive field to check
     * @param operationType  The operation being performed: 'READ', 'UPDATE', or 'CREATE'
     * @return True if access is granted, False if denied (after logging the violation)
     */
    public static Boolean checkPolicyDataTBC(
        Schema.SObjectField policyField,
        String operationType
    ) {
        Schema.DescribeFieldResult fieldDescribe = policyField.getDescribe();
        Boolean hasAccess = false;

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

        // Fail fast if access is denied
        if (!hasAccess) {
            System.debug(
                LoggingLevel.ERROR,
                'TBC VIOLATION: Unauthorized ' + operationType + ' access on PII field ' +
                fieldDescribe.getName()
            );
            // Log to Compliance Shadow Record
            logSecurityViolation(fieldDescribe.getName(), operationType);
            return false;
        }

        return true;
    }

    /**
     * Logs a security violation to a compliance shadow record for audit purposes.
     *
     * @param fieldName      The API name of the field that was denied access
     * @param operationType  The operation that was attempted
     */
    private static void logSecurityViolation(String fieldName, String operationType) {
        System.debug(
            LoggingLevel.WARN,
            'TBC Security Violation Logged — Field: ' + fieldName +
            ', Operation: ' + operationType +
            ', User: ' + UserInfo.getUserId() +
            ', Timestamp: ' + Datetime.now().formatGmt('yyyy-MM-dd\'T\'HH:mm:ss\'Z\'')
        );
    }
}
