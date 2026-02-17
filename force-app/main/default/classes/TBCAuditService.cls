/**
 * TBC Audit Service: Compliance Shadow Record Management
 * Purpose: Immutable audit trail for high-risk AI decisions
 *
 * This utility class uses 'without sharing' to bypass sharing rules and exposes
 * a static bypass flag so that standard triggers and validation rules can be
 * skipped during the critical audit-logging process.
 */
public without sharing class TBCAuditService {

    /** When true, triggers and validation rules should allow the operation through. */
    public static Boolean bypassTriggersAndValidation = false;

    /**
     * Creates an immutable Compliance Shadow Record for a given AI decision.
     *
     * @param decisionRecordId  The Id of the originating decision record
     * @param modelVersion      AI model version string (essential for audit-failure mitigation)
     * @param score             Model confidence / risk score
     * @param overrideReason    Human-in-the-loop override reason (nullable)
     * @param xaiFactors        Explainable-AI factors (nullable, may be JSON)
     */
    public static void logShadowRecord(
        Id decisionRecordId,
        String modelVersion,
        Decimal score,
        String overrideReason,
        String xaiFactors
    ) {
        // Enable bypass so triggers / validation rules do not block the audit insert
        bypassTriggersAndValidation = true;

        try {
            // Create immutable audit record
            Compliance_Shadow_Record__c shadow = new Compliance_Shadow_Record__c(
                Decision_Record_Link__c   = decisionRecordId,
                AI_Model_Version__c       = modelVersion,
                AI_Score__c               = score,
                HIL_Override_Reason__c    = overrideReason,
                XAI_Explanation_Factors__c = xaiFactors,
                Logged_DateTime__c        = System.now(),
                Running_User__c           = UserInfo.getUserId()
            );

            // Use Database.insert with allOrNone=false to log failures gracefully
            // Prioritize audit trail over immediate transaction success
            Database.SaveResult result = Database.insert(shadow, false);

            if (!result.isSuccess()) {
                // Critical: If audit fails, halt the business process
                for (Database.Error error : result.getErrors()) {
                    System.debug(LoggingLevel.ERROR, 'TBC AUDIT FAILURE: ' + error.getMessage());
                }
                throw new TBCException('Audit logging failed - decision cannot proceed');
            }

            // Call external audit API for off-platform immutability
            callExternalAuditAPI(shadow.Id);
        } finally {
            // Always reset the bypass flag regardless of outcome
            bypassTriggersAndValidation = false;
        }
    }

    /**
     * Enqueues an asynchronous callout to an external audit API so the shadow
     * record is persisted off-platform for additional immutability guarantees.
     *
     * @param shadowRecordId  The Id of the newly inserted Compliance Shadow Record
     */
    @TestVisible
    private static void callExternalAuditAPI(Id shadowRecordId) {
        if (shadowRecordId != null && !System.isBatch() && !System.isFuture() && !System.isQueueable()) {
            System.enqueueJob(new ExternalAuditCallout(shadowRecordId));
        }
    }

    /**
     * Queueable job that performs the external audit API callout.
     * Uses Queueable (rather than @future) so we can pass complex state and
     * chain additional jobs if needed.
     */
    public class ExternalAuditCallout implements Queueable, Database.AllowsCallouts {
        private final Id shadowRecordId;

        public ExternalAuditCallout(Id shadowRecordId) {
            this.shadowRecordId = shadowRecordId;
        }

        public void execute(QueueableContext context) {
            Compliance_Shadow_Record__c shadow = [
                SELECT Id, Decision_Record_Link__c, AI_Model_Version__c,
                       AI_Score__c, HIL_Override_Reason__c,
                       XAI_Explanation_Factors__c, Logged_DateTime__c,
                       Running_User__c
                FROM Compliance_Shadow_Record__c
                WHERE Id = :shadowRecordId
                LIMIT 1
            ];

            HttpRequest req = new HttpRequest();
            req.setEndpoint('callout:TBC_Audit_API/shadow-records');
            req.setMethod('POST');
            req.setHeader('Content-Type', 'application/json');
            req.setBody(JSON.serialize(shadow));

            Http http = new Http();
            HttpResponse res = http.send(req);

            if (res.getStatusCode() < 200 || res.getStatusCode() >= 300) {
                System.debug(
                    LoggingLevel.ERROR,
                    'TBC EXTERNAL AUDIT FAILURE: HTTP ' + res.getStatusCode()
                        + ' - ' + res.getBody()
                );
            }
        }
    }

    /** Custom exception thrown when audit logging fails. */
    public class TBCException extends Exception {}
}
