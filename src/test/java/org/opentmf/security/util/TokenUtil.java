package org.opentmf.security.util;

import lombok.experimental.UtilityClass;

@UtilityClass
public class TokenUtil {

  /**
   * A Keycloak-shaped token that expired in 2024, signed with a key no test trusts:
   * <pre>
   *   {
   *   "exp": 1725524373,
   *   "iat": 1725520773,
   *   "jti": "c62aed73-f6c7-4597-9e40-18b74bd1cb2c",
   *   "iss": "http://localhost:8000/realms/rehearsal-realm",
   *   "aud": [
   *     "realm-management",
   *     "account"
   *   ],
   *   "sub": "a6d5a538-62c6-4dba-a28a-2cd380381c2c",
   *   "typ": "Bearer",
   *   "azp": "backend_clients",
   *   "sid": "b3c0aaa7-6132-418e-8413-4b17c8d5c164",
   *   "acr": "1",
   *   "allowed-origins": [
   *     ""
   *   ],
   *   "realm_access": {
   *     "roles": [
   *       "offline_access",
   *       "default-roles-rehearsal-realm",
   *       "uma_authorization"
   *     ]
   *   },
   *   "resource_access": {
   *     "realm-management": {
   *       "roles": [
   *         "view-users",
   *         "query-groups",
   *         "query-users"
   *       ]
   *     },
   *     "account": {
   *       "roles": [
   *         "manage-account",
   *         "manage-account-links",
   *         "view-profile"
   *       ]
   *     },
   *     "backend_clients": {
   *       "roles": [
   *         "read"
   *       ]
   *     }
   *   },
   *   "scope": "openid profile email",
   *   "email_verified": true,
   *   "name": "Reader Reader",
   *   "groups": [
   *     "read"
   *   ],
   *   "preferred_username": "reader@example.com",
   *   "given_name": "Reader",
   *   "family_name": "Reader",
   *   "email": "reader@example.com"
   * }
   * </pre>>
   */
  public static final String EXPIRED_READER_TOKEN = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InVudHJ1c3RlZC1rZXkifQ.eyJleHAiOjE3MjU1MjQzNzMsImlhdCI6MTcyNTUyMDc3MywianRpIjoiYzYyYWVkNzMtZjZjNy00NTk3LTllNDAtMThiNzRiZDFjYjJjIiwiaXNzIjoiaHR0cDovL2xvY2FsaG9zdDo4MDAwL3JlYWxtcy9yZWhlYXJzYWwtcmVhbG0iLCJhdWQiOlsicmVhbG0tbWFuYWdlbWVudCIsImFjY291bnQiXSwic3ViIjoiYTZkNWE1MzgtNjJjNi00ZGJhLWEyOGEtMmNkMzgwMzgxYzJjIiwidHlwIjoiQmVhcmVyIiwiYXpwIjoiYmFja2VuZF9jbGllbnRzIiwic2lkIjoiYjNjMGFhYTctNjEzMi00MThlLTg0MTMtNGIxN2M4ZDVjMTY0IiwiYWNyIjoiMSIsImFsbG93ZWQtb3JpZ2lucyI6WyIiXSwicmVhbG1fYWNjZXNzIjp7InJvbGVzIjpbIm9mZmxpbmVfYWNjZXNzIiwiZGVmYXVsdC1yb2xlcy1yZWhlYXJzYWwtcmVhbG0iLCJ1bWFfYXV0aG9yaXphdGlvbiJdfSwicmVzb3VyY2VfYWNjZXNzIjp7InJlYWxtLW1hbmFnZW1lbnQiOnsicm9sZXMiOlsidmlldy11c2VycyIsInF1ZXJ5LWdyb3VwcyIsInF1ZXJ5LXVzZXJzIl19LCJhY2NvdW50Ijp7InJvbGVzIjpbIm1hbmFnZS1hY2NvdW50IiwibWFuYWdlLWFjY291bnQtbGlua3MiLCJ2aWV3LXByb2ZpbGUiXX0sImJhY2tlbmRfY2xpZW50cyI6eyJyb2xlcyI6WyJyZWFkIl19fSwic2NvcGUiOiJvcGVuaWQgcHJvZmlsZSBlbWFpbCIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJuYW1lIjoiUmVhZGVyIFJlYWRlciIsImdyb3VwcyI6WyJyZWFkIl0sInByZWZlcnJlZF91c2VybmFtZSI6InJlYWRlckBleGFtcGxlLmNvbSIsImdpdmVuX25hbWUiOiJSZWFkZXIiLCJmYW1pbHlfbmFtZSI6IlJlYWRlciIsImVtYWlsIjoicmVhZGVyQGV4YW1wbGUuY29tIn0.NoaB2yteK9sS5DfKZau93DRw2vA9bkVGx3UQdcyVydVa0ox6L5_tAIAI10V7M1WL7vmiJQHeif4S0HjsbtjtVnrd4KBvC1hVte85slXdEER15RlxHX4O_SBWdLlR3wEQNQi24cyvaNh8G5L13tM6cWyloP8oGolg3OoEpH_anrg-WrOGZHcAB-wVIKXlx74Pudi-qPegHY2XqHImM_xPNFGYPOWLb8ohqHq7XCqs_JmKSRyOlxMwGM1fp-Ed-PDxnbndERbZbzx3Q3jks4CdjH3yOladWFbBioj067lv5ScNoSi0NHITc1u2BHHgWEbFBkWu0JlA5RhLZovf2N_Q0Q";

  /** An expired token of another provider, signed with a key no test trusts. */
  public static final String DIFFERENT_PROVIDER_TOKEN = "eyJ4NXQiOiJvdGhlci1pZHAta2V5Iiwia2lkIjoib3RoZXItaWRwLWtleV9SUzI1NiIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiJzb21lb25lQGV4YW1wbGUuY29tIiwiYXVkIjoib3RoZXItY2xpZW50IiwibmJmIjoxNjc3ODU4MDkxLCJhenAiOiJvdGhlci1jbGllbnQiLCJzY29wZSI6Im9wZW5pZCIsIm9yZ2FuaXphdGlvbiI6Ik9SRy0xIiwiaXNzIjoiaHR0cHM6Ly9vdGhlci1pZHAuZXhhbXBsZS50ZXN0L29hdXRoMi90b2tlbiIsImdyb3VwcyI6WyJBRE1JTl9BTEwiLCJJbnRlcm5hbC9ldmVyeW9uZSJdLCJleHAiOjE2Nzc4NjE2OTEsImlhdCI6MTY3Nzg1ODA5MSwianRpIjoiMmIyNjYzNWMtNTg0Ni00OWJhLWJhMjEtNWJjYTU5YTQzZDEwIn0.H40y0kRAfSPU0aU5XaXvTHA9TS70_XMD4-cG3ne7mb5viuOQ0CiNLSx5rs6cyTysKTk9lWHoEofRd3MkrBcLKlrYg12-ND6gXEkBYJ68f-CW0sCZLmtazytUJIT_LyCtFJ4oIZVOpaagDliGPNjWfzRH3eOP6B_bCK6ExhnO5N63pvv1Z8jK3-9V3z6KKK_rnZe91hHxF2eZ43ymMK2UskiDQd_2vc2LjXyhoRXLAdMf6L8JE7ETX1TW8j2GTscRIaLpWcrhaeXrgUbn0qeuui6NqlCzrlv73I5Wrz18imrfiOvqhnW37JGsAC_r4Ja8xbYmVxgJzYFqL5x5P2nBVw";

  /** for jwk-set.json */
  public static final String WRITE_TOKEN = "eyJ4NXQiOiJvcGVudG1mLXRlc3Qta2V5Iiwia2lkIjoib3BlbnRtZi10ZXN0LWtleSIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiJ3cml0ZXIiLCJhdWQiOiJ0ZXN0LWNsaWVudCIsIm5iZiI6MTY0NzMzNTQ0NCwiYXpwIjoidGVzdC1jbGllbnQiLCJzY29wZSI6Im9wZW5pZCIsImlzcyI6Imh0dHBzOi8vbG9jYWxob3N0Ojk0NDMvb2F1dGgyL3Rva2VuIiwiZ3JvdXBzIjpbInJlYWQiLCJJbnRlcm5hbC9ldmVyeW9uZSIsIkFwcGxpY2F0aW9uL3dyaXRlIiwid3JpdGUiXSwiZXhwIjo0ODAzMDk1NDQ0LCJpYXQiOjE2NDczMzU0NDQsImp0aSI6IjU5N2MyNTA3LWFlNTMtNDE1Mi1hMTcwLTIyODgzODIwNzZiYyJ9.sOmREQ7n8j5KcYxkRK7ZxhB7qno3RFgvb5_dLUy-R4H8zHNwYxE0OT-4zKWG9al7DRFB6vq1deEtBypLCo_cix5KG3pi-Eoqt6qc5hxkiYmAuTzVRX5BUAQibFOKOBSQdYQSblGQHkuXkJ2e_Icr_J6bm9-oT73gsJVeFVGjy9aooT-hSAkwH9dbZBAzChk8yYCZeAj2fED-O5lQXebnffMPoyQCXlje-2HrxGs6ZhHADr4Ha3mD1Jy-sFpANqzFOjGrb6lJ5uZ6UV87FN_NZPeQ94GE1kg5goy0rdw_-idwB3K3n8RCc66wnJ8ThKJ1OIY1gM_W0LJNTkLYTqb4HA";
  /** for jwk-set.json */
  public static final String READ_TOKEN = "eyJ4NXQiOiJvcGVudG1mLXRlc3Qta2V5Iiwia2lkIjoib3BlbnRtZi10ZXN0LWtleSIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiJyZWFkZXIiLCJhdWQiOiJ0ZXN0LWNsaWVudCIsIm5iZiI6MTY0NzMzNTIxOSwiYXpwIjoidGVzdC1jbGllbnQiLCJzY29wZSI6Im9wZW5pZCIsImlzcyI6Imh0dHBzOi8vbG9jYWxob3N0Ojk0NDMvb2F1dGgyL3Rva2VuIiwiZ3JvdXBzIjpbInJlYWQiLCJJbnRlcm5hbC9ldmVyeW9uZSJdLCJleHAiOjQ4MDMwOTUyMTksImlhdCI6MTY0NzMzNTIxOSwianRpIjoiNWQwOGRiNmQtMDAwYi00M2QxLWFlNGUtYzY0NzY4NzZmNzBmIn0.X_0tC9HiSs3QYwu8VALQ3RHGuMxy6qfeoBVz7fXYSjiSHyUMK41qCSnxkA8eYEC32FvoMiBVGs39MkYQZtBL7NAd9L4u2F8Ju_7QehyWOliTHapuebUPwJ49ss412ZMOxYjYICGi-K6eXmmQ4Uwqdbkcp8jZAZNxATUyLLivf2oe5OSmRoyIFTCt_8Q0uleBLr6hArHrlrf78zwPr6LzknEn8c0cVegN0RodZQLUjlTdo20Mv5m9z9x3ffCmYU-n4fIKxrnZIfBVc6sE2ToPro7WtSXz3obXGLKawg4bjivKjNrnVacABQ5elzoyzPmRzdQomIY2z3p0vITupGyxIg";
  /** The same token as {@link #DIFFERENT_PROVIDER_TOKEN}. */
  public static final String EXPIRED_TOKEN = "eyJ4NXQiOiJvdGhlci1pZHAta2V5Iiwia2lkIjoib3RoZXItaWRwLWtleV9SUzI1NiIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiJzb21lb25lQGV4YW1wbGUuY29tIiwiYXVkIjoib3RoZXItY2xpZW50IiwibmJmIjoxNjc3ODU4MDkxLCJhenAiOiJvdGhlci1jbGllbnQiLCJzY29wZSI6Im9wZW5pZCIsIm9yZ2FuaXphdGlvbiI6Ik9SRy0xIiwiaXNzIjoiaHR0cHM6Ly9vdGhlci1pZHAuZXhhbXBsZS50ZXN0L29hdXRoMi90b2tlbiIsImdyb3VwcyI6WyJBRE1JTl9BTEwiLCJJbnRlcm5hbC9ldmVyeW9uZSJdLCJleHAiOjE2Nzc4NjE2OTEsImlhdCI6MTY3Nzg1ODA5MSwianRpIjoiMmIyNjYzNWMtNTg0Ni00OWJhLWJhMjEtNWJjYTU5YTQzZDEwIn0.H40y0kRAfSPU0aU5XaXvTHA9TS70_XMD4-cG3ne7mb5viuOQ0CiNLSx5rs6cyTysKTk9lWHoEofRd3MkrBcLKlrYg12-ND6gXEkBYJ68f-CW0sCZLmtazytUJIT_LyCtFJ4oIZVOpaagDliGPNjWfzRH3eOP6B_bCK6ExhnO5N63pvv1Z8jK3-9V3z6KKK_rnZe91hHxF2eZ43ymMK2UskiDQd_2vc2LjXyhoRXLAdMf6L8JE7ETX1TW8j2GTscRIaLpWcrhaeXrgUbn0qeuui6NqlCzrlv73I5Wrz18imrfiOvqhnW37JGsAC_r4Ja8xbYmVxgJzYFqL5x5P2nBVw";
}
