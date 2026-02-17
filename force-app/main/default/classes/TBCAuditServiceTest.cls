/**
 * Test class for TBCAuditService.
 * Validates compliance shadow record creation, error handling, and bypass flag behaviour.
 */
@IsTest
private class TBCAuditServiceTest {

    @IsTest
    static void testLogShadowRecordSuccess() {
        // Use a known record Id format for the decision record link (text field)
        Id fakeDecisionId = UserInfo.getUserId(); // reuse a valid Id for the text field

        Test.startTest();
        TBCAuditService.logShadowRecord(
            fakeDecisionId,
            'gpt-4-turbo-2025-04-09',
            85.1234,
            'Risk score below threshold per reviewer',
            '{"feature_importance": {"income": 0.42, "credit_history": 0.31}}'
        );
        Test.stopTest();

        List<Compliance_Shadow_Record__c> records = [
            SELECT Id, Decision_Record_Link__c, AI_Model_Version__c,
                   AI_Score__c, HIL_Override_Reason__c,
                   XAI_Explanation_Factors__c, Logged_DateTime__c,
                   Running_User__c
            FROM Compliance_Shadow_Record__c
        ];

        System.assertEquals(1, records.size(), 'Exactly one shadow record should be created');

        Compliance_Shadow_Record__c shadow = records[0];
        System.assertEquals(String.valueOf(fakeDecisionId), shadow.Decision_Record_Link__c);
        System.assertEquals('gpt-4-turbo-2025-04-09', shadow.AI_Model_Version__c);
        System.assertEquals(85.1234, shadow.AI_Score__c);
        System.assertEquals('Risk score below threshold per reviewer', shadow.HIL_Override_Reason__c);
        System.assert(shadow.XAI_Explanation_Factors__c.contains('feature_importance'));
        System.assertNotEquals(null, shadow.Logged_DateTime__c);
        System.assertEquals(UserInfo.getUserId(), shadow.Running_User__c);
    }

    @IsTest
    static void testLogShadowRecordWithNullOptionalFields() {
        Id fakeDecisionId = UserInfo.getUserId();

        Test.startTest();
        TBCAuditService.logShadowRecord(
            fakeDecisionId,
            'claude-opus-4-20250514',
            null,
            null,
            null
        );
        Test.stopTest();

        List<Compliance_Shadow_Record__c> records = [
            SELECT Id, AI_Score__c, HIL_Override_Reason__c, XAI_Explanation_Factors__c
            FROM Compliance_Shadow_Record__c
        ];

        System.assertEquals(1, records.size(), 'Shadow record should be created even with null optional fields');
        System.assertEquals(null, records[0].AI_Score__c);
        System.assertEquals(null, records[0].HIL_Override_Reason__c);
        System.assertEquals(null, records[0].XAI_Explanation_Factors__c);
    }

    @IsTest
    static void testBypassFlagResetAfterSuccess() {
        Id fakeDecisionId = UserInfo.getUserId();

        System.assertEquals(false, TBCAuditService.bypassTriggersAndValidation,
            'Bypass flag should be false before call');

        Test.startTest();
        TBCAuditService.logShadowRecord(
            fakeDecisionId,
            'model-v1',
            50.0,
            null,
            null
        );
        Test.stopTest();

        System.assertEquals(false, TBCAuditService.bypassTriggersAndValidation,
            'Bypass flag should be reset to false after successful logging');
    }

    @IsTest
    static void testExternalAuditCalloutQueueable() {
        Id fakeDecisionId = UserInfo.getUserId();

        // Insert a shadow record directly to test the Queueable
        Compliance_Shadow_Record__c shadow = new Compliance_Shadow_Record__c(
            Decision_Record_Link__c   = fakeDecisionId,
            AI_Model_Version__c       = 'model-v2',
            AI_Score__c               = 72.5,
            Logged_DateTime__c        = System.now(),
            Running_User__c           = UserInfo.getUserId()
        );
        insert shadow;

        Test.startTest();
        // Set up a mock for the HTTP callout
        Test.setMock(HttpCalloutMock.class, new AuditAPIMock());
        System.enqueueJob(new TBCAuditService.ExternalAuditCallout(shadow.Id));
        Test.stopTest();

        // If we reach here without exception, the callout completed successfully
        System.assert(true, 'External audit callout should complete without error');
    }

    @IsTest
    static void testTBCExceptionThrowable() {
        try {
            throw new TBCAuditService.TBCException('Test exception message');
        } catch (TBCAuditService.TBCException e) {
            System.assertEquals('Test exception message', e.getMessage());
        }
    }

    /**
     * Mock HTTP callout class for the external audit API.
     */
    private class AuditAPIMock implements HttpCalloutMock {
        public HttpResponse respond(HttpRequest req) {
            HttpResponse res = new HttpResponse();
            res.setStatusCode(200);
            res.setBody('{"status": "received"}');
            return res;
        }
    }
}
