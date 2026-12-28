"""Parent verification before legitimate local removal. Password stays off command line."""
from getpass import getpass

from .main import default_state_dir, load_config
from .store import Store
from .transport import APIError


def uninstall_device(directory, username, password, transport=None):
    transport = transport or load_config(directory)
    store = Store(directory)
    try:
        credentials = store.get('credentials')
        if not credentials:
            raise SystemExit('No enrolled device credentials found in local cache.')
        transport.access_token = credentials['access_token']
        path = '/devices/' + credentials['device_id'] + '/uninstall'
        payload = {'username': username, 'password': password}
        try:
            transport.request('POST', path, payload)
        except APIError as error:
            if error.status != 401 or not credentials.get('refresh_token'):
                raise
            fresh = transport.request('POST', '/auth/refresh', {
                'device_id': credentials['device_id'],
                'refresh_token': credentials['refresh_token'],
            }, authenticated=False)
            credentials.update(fresh)
            transport.access_token = fresh['access_token']
            store.set('credentials', credentials)
            transport.request('POST', path, payload)
    finally:
        store.close()


def main():
    directory = default_state_dir()
    username = input('Parent username: ').strip()
    password = getpass('Parent password: ')
    # Uninstall authorization is an explicit server route using the device bearer
    # and parent credentials; the server checks ownership and logs revocation.
    uninstall_device(directory, username, password)
    print('Parent verified; server revoked device. Continue local removal.')


if __name__ == '__main__':
    main()
