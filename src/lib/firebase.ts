import { initializeApp } from 'firebase/app';
import {
  FacebookAuthProvider,
  GoogleAuthProvider,
  getAuth,
  onAuthStateChanged,
  reauthenticateWithPopup,
  signInWithPopup,
  signOut,
  type User as FirebaseUser,
} from 'firebase/auth';
import {
  collection,
  deleteField,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import blueprint from '../../firebase-blueprint.json';
import type { ThemePref } from '../shared/types.ts';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

const facebookProvider = new FacebookAuthProvider();
facebookProvider.addScope('email');
facebookProvider.addScope('public_profile');

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

export function subscribeToFirebaseAuth(
  callback: (state: { authReady: boolean; firebaseUser: FirebaseUser | null }) => void
): () => void {
  return onAuthStateChanged(auth, (firebaseUser) => {
    callback({ authReady: true, firebaseUser });
  });
}

export async function signInWithGooglePopup(): Promise<{ idToken: string; user: FirebaseUser }> {
  const credential = await signInWithPopup(auth, googleProvider);
  const idToken = await credential.user.getIdToken(true);
  return { idToken, user: credential.user };
}

export async function signInWithFacebookPopup(): Promise<{ idToken: string; user: FirebaseUser }> {
  const credential = await signInWithPopup(auth, facebookProvider);
  const idToken = await credential.user.getIdToken(true);
  return { idToken, user: credential.user };
}

export async function getProviderLinkIdToken(provider: 'google' | 'facebook'): Promise<{ idToken: string; provider: 'google' | 'facebook' }> {
  const chosen = provider === 'facebook' ? facebookProvider : googleProvider;
  const credential = await signInWithPopup(auth, chosen);
  const idToken = await credential.user.getIdToken(true);
  return { idToken, provider };
}

export function formatAuthProviderError(err: unknown, providerLabel: string): string | null {
  const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: unknown }).code) : '';
  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
    return null;
  }
  if (code === 'auth/popup-blocked') {
    return `Your browser blocked the ${providerLabel} sign-in window. Allow pop-ups for this site and try again.`;
  }
  if (code === 'auth/account-exists-with-different-credential') {
    return 'An account already exists with this email using a different sign-in method. Sign in with your existing method first, then link it in Profile.';
  }
  if (code === 'auth/operation-not-allowed' || code === 'auth/configuration-not-found') {
    return `${providerLabel} sign-in is not yet enabled in the identity provider console.`;
  }
  if (code === 'auth/too-many-requests') {
    return 'Too many attempts. Please wait a few minutes before trying again.';
  }
  if (err instanceof Error && err.message && !err.message.includes('Firebase:')) {
    return err.message;
  }
  return `${providerLabel} sign-in could not be completed. Please try again.`;
}

export async function reauthenticateWithGoogleStepUp(): Promise<string> {
  const current = auth.currentUser;
  const credential = current
    ? await reauthenticateWithPopup(current, googleProvider)
    : await signInWithPopup(auth, googleProvider);
  return credential.user.getIdToken(true);
}

export async function signOutFirebase(): Promise<void> {
  if (auth.currentUser) {
    await signOut(auth);
  }
}

// Validation synchronicity helpers parsed directly from firebase-blueprint.json
const VALID_ID_RE = new RegExp(blueprint.entities.UserPublicProfile.properties.uid.pattern);
const MAX_DISPLAY_NAME = blueprint.entities.UserPublicProfile.properties.displayName.maxLength;
const MAX_DEPARTMENT = blueprint.entities.UserPublicProfile.properties.department.maxLength;

function sanitizeBoundedText(raw: string, maxLen: number, fallback: string): string {
  const clean = raw.replace(/[\u0000-\u001F\u007F<>]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!clean) return fallback;
  return clean.slice(0, maxLen);
}

/**
 * Syncs only non-PII workspace profile stub + privacy preference flags to Firestore
 * under strict blueprint bounds when authenticated with a verified Firebase user.
 */
export async function syncFirebaseUserPreferences(params: {
  displayName: string;
  department: string;
  themePref: ThemePref;
  hideEmailFromDirectory: boolean;
}): Promise<void> {
  const fbUser = auth.currentUser;
  if (!fbUser || !fbUser.emailVerified || !VALID_ID_RE.test(fbUser.uid)) {
    return;
  }

  const uid = fbUser.uid;
  const safeDisplayName = sanitizeBoundedText(params.displayName, MAX_DISPLAY_NAME, 'Member');
  const safeDepartment = sanitizeBoundedText(params.department, MAX_DEPARTMENT, 'Operations');
  const safeTheme: ThemePref = ['light', 'dark', 'system'].includes(params.themePref)
    ? params.themePref
    : 'light';

  const userPath = `users/${uid}`;
  const userRef = doc(db, 'users', uid);
  try {
    const snap = await getDoc(userRef);
    if (!snap.exists()) {
      await setDoc(userRef, {
        uid,
        displayName: safeDisplayName,
        department: safeDepartment,
        role: 'employee',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(userRef, {
        displayName: safeDisplayName,
        department: safeDepartment,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, userPath);
  }

  const privatePath = `users/${uid}/private/contact`;
  const privateRef = doc(db, 'users', uid, 'private', 'contact');
  try {
    const snap = await getDoc(privateRef);
    if (!snap.exists()) {
      await setDoc(privateRef, {
        uid,
        hideEmailFromDirectory: Boolean(params.hideEmailFromDirectory),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(privateRef, {
        hideEmailFromDirectory: Boolean(params.hideEmailFromDirectory),
        hidePhoneFromDirectory: deleteField(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, privatePath);
  }

  const prefPath = `user_preferences/${uid}`;
  const prefRef = doc(db, 'user_preferences', uid);
  try {
    const snap = await getDoc(prefRef);
    if (!snap.exists()) {
      await setDoc(prefRef, {
        uid,
        themePref: safeTheme,
        hideEmailFromDirectory: Boolean(params.hideEmailFromDirectory),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(prefRef, {
        themePref: safeTheme,
        hideEmailFromDirectory: Boolean(params.hideEmailFromDirectory),
        hidePhoneFromDirectory: deleteField(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, prefPath);
  }
}

export interface FirestoreSecurityNote {
  id: string;
  ownerId: string;
  title: string;
  body: string;
  status: 'active' | 'archived';
  tags: string[];
}

const NOTE_TITLE_MIN = blueprint.entities.SecurityNote.properties.title.minLength;
const NOTE_TITLE_MAX = blueprint.entities.SecurityNote.properties.title.maxLength;
const NOTE_BODY_MIN = blueprint.entities.SecurityNote.properties.body.minLength;
const NOTE_BODY_MAX = blueprint.entities.SecurityNote.properties.body.maxLength;

export async function loadMySecurityNotes(): Promise<FirestoreSecurityNote[]> {
  const fbUser = auth.currentUser;
  if (!fbUser || !fbUser.emailVerified || !VALID_ID_RE.test(fbUser.uid)) {
    return [];
  }
  const pathForList = 'security_notes';
  try {
    const q = query(
      collection(db, pathForList),
      where('ownerId', '==', fbUser.uid),
      limit(20)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id ?? d.id),
          ownerId: String(data.ownerId ?? fbUser.uid),
          title: String(data.title ?? ''),
          body: String(data.body ?? ''),
          status: (data.status === 'archived' ? 'archived' : 'active') as 'active' | 'archived',
          tags: Array.isArray(data.tags) ? data.tags.slice(0, 5).map(String) : [],
        };
      })
      .filter((n) => n.status === 'active');
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, pathForList);
  }
}

export async function createSecurityNote(titleInput: string, bodyInput: string): Promise<FirestoreSecurityNote> {
  const fbUser = auth.currentUser;
  if (!fbUser || !fbUser.emailVerified || !VALID_ID_RE.test(fbUser.uid)) {
    throw new Error('Verified Firebase Authentication is required to save private notes.');
  }
  const title = sanitizeBoundedText(titleInput, NOTE_TITLE_MAX, '');
  const body = sanitizeBoundedText(bodyInput, NOTE_BODY_MAX, '');
  if (title.length < NOTE_TITLE_MIN || body.length < NOTE_BODY_MIN) {
    throw new Error(`Note title (${NOTE_TITLE_MIN}-${NOTE_TITLE_MAX} chars) and content (${NOTE_BODY_MIN}-${NOTE_BODY_MAX} chars) are required.`);
  }
  const noteId = `note_${Date.now().toString(36)}_${crypto.randomUUID().slice(0, 8)}`;
  const notePath = `security_notes/${noteId}`;
  try {
    await setDoc(doc(db, 'security_notes', noteId), {
      id: noteId,
      ownerId: fbUser.uid,
      title,
      body,
      status: 'active',
      tags: ['private'],
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return {
      id: noteId,
      ownerId: fbUser.uid,
      title,
      body,
      status: 'active',
      tags: ['private'],
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, notePath);
  }
}

export async function archiveSecurityNote(noteId: string): Promise<void> {
  const fbUser = auth.currentUser;
  if (!fbUser || !fbUser.emailVerified || !VALID_ID_RE.test(noteId)) {
    throw new Error('Verified Firebase Authentication is required.');
  }
  const notePath = `security_notes/${noteId}`;
  try {
    await updateDoc(doc(db, 'security_notes', noteId), {
      status: 'archived',
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, notePath);
  }
}
