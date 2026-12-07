import { api, setCsrf, type Me } from './api';

/** The signed-in admin, loaded once by the layout. */
export const session = $state<{ me: Me | null; error: string }>({ me: null, error: '' });

export async function loadSession() {
  try {
    const me = await api.get<Me>('/me');
    setCsrf(me.csrf ?? '');
    session.me = me;
  } catch (e) {
    session.error = (e as Error).message;
  }
}
