from unittest import TestCase
from unittest import mock

from django.conf import settings

if not settings.configured:
    settings.configure(
        AUTH0={},
        DEFAULT_AUTO_FIELD='django.db.models.AutoField',
        INSTALLED_APPS=[
            'django.contrib.auth',
            'django.contrib.contenttypes',
        ],
        SECRET_KEY='test',
    )

import django

django.setup()

from rest_framework_auth0 import authentication
from rest_framework_auth0.authentication import Auth0JSONWebTokenAuthentication


class Auth0JSONWebTokenAuthenticationTests(TestCase):
    def test_replaces_pipe_characters_by_default(self):
        auth = Auth0JSONWebTokenAuthentication()

        self.assertEqual(auth.get_username('auth0|123456'), 'auth0.123456')

    def test_preserves_pipe_characters_when_configured(self):
        auth = Auth0JSONWebTokenAuthentication()

        with mock.patch.object(
            authentication.auth0_api_settings,
            'REPLACE_PIPE_FOR_DOTS_IN_USERNAME',
            False,
        ):
            self.assertEqual(auth.get_username('auth0|123456'), 'auth0|123456')
