package com.slopus.happy.connection

import androidx.credentials.PasswordCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.NoCredentialException
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** What Credential Manager hands back, read for the ID token. */
@RunWith(AndroidJUnit4::class)
class GoogleSignInTest {
    @Test
    fun readsTheIdTokenOfAGoogleCredential() {
        // Google's builder reads the token's claims, so it is a JWT.
        val token = jwt("902947412706-web.apps.googleusercontent.com", tag = "g1")
        val credential = GoogleIdTokenCredential.Builder().setId("person@example.com").setIdToken(token).build()
        assertEquals(GoogleCredential.Token(token), GoogleSignIn.read(credential))
    }

    @Test
    fun anythingElseIsAFailure() {
        assertEquals(GoogleCredential.Failed, GoogleSignIn.read(PasswordCredential("person", "secret")))
    }

    /** Play services' refusal of an app whose signing SHA-1 it doesn't know comes as a cancel: the browser's sign-in, not silence. */
    @Test
    fun aRefusedSigningKeyGoesToTheBrowserNotACancel() {
        assertEquals(GoogleCredential.Unavailable, GoogleSignIn.outcome(GetCredentialCancellationException("[16] Account reauth failed.")))
        assertEquals(GoogleCredential.Unavailable, GoogleSignIn.outcome(GetCredentialUnknownException("[28444] Developer console is not set up correctly.")))
    }

    @Test
    fun theSheetClosedIsACancelAndOtherErrorsKeepTheirMeaning() {
        assertEquals(GoogleCredential.Cancelled, GoogleSignIn.outcome(GetCredentialCancellationException("activity is cancelled by the user.")))
        assertEquals(GoogleCredential.Cancelled, GoogleSignIn.outcome(GetCredentialCancellationException()))
        assertEquals(GoogleCredential.Unavailable, GoogleSignIn.outcome(NoCredentialException("No credentials available")))
        assertEquals(GoogleCredential.Failed, GoogleSignIn.outcome(GetCredentialUnknownException("[8] Internal error")))
    }
}
