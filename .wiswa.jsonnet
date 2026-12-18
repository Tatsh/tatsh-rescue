local utils = import 'utils.libjsonnet';

{
  uses_user_defaults: true,
  // Project-specific
  description: 'Build, write, maintain, and test a signed Gentoo and systemd rescue drive with an encrypted key vault.',
  keywords: ['dm-verity', 'gentoo', 'luks', 'rescue', 'secure boot', 'systemd', 'virtualbox'],
  project_name: 'tatsh-rescue',
  version: '0.0.1',
  want_main: true,
  want_flatpak: false,
  want_snap: false,
  supported_platforms: 'linux',
  supported_python_versions: ['3.11', '3.12', '3.13', '3.14'],
  package_json+: {
    cspell+: {
      ignorePaths+: ['tatsh_rescue/data/**'],
    },
  },
  pyproject+: {
    tool+: {
      pytest+: {
        ini_options+: {
          asyncio_default_fixture_loop_scope: 'function',
          asyncio_mode: 'auto',
        },
      },
      coverage+: {
        report+: {
          omit+: ['tatsh_rescue/typing.py', 'tests/fakes.py'],
        },
        run+: {
          omit+: ['tatsh_rescue/typing.py', 'tests/fakes.py'],
        },
      },
      poetry+: {
        dependencies+: {
          anyio: utils.latestPypiPackageVersionCaret('anyio'),
          keyring: utils.latestPypiPackageVersionCaret('keyring'),
          niquests: utils.latestPypiPackageVersionCaret('niquests'),
          'niquests-cache': utils.latestPypiPackageVersionCaret('niquests-cache'),
          platformdirs: utils.latestPypiPackageVersionCaret('platformdirs'),
          pydantic: utils.latestPypiPackageVersionCaret('pydantic'),
          rich: utils.latestPypiPackageVersionCaret('rich'),
          'typing-extensions': utils.latestPypiPackageVersionCaret('typing-extensions'),
          'virt-firmware': utils.latestPypiPackageVersionCaret('virt-firmware'),
        },
        group+: {
          tests+: {
            dependencies+: {
              'niquests-mock': utils.latestPypiPackageVersionCaret('niquests-mock'),
              'pytest-asyncio': utils.latestPypiPackageVersionCaret('pytest-asyncio'),
            },
          },
        },
      },
      uv+: {
        'exclude-newer-package': {
          'niquests-cache': false,
          'niquests-mock': false,
        },
      },
    },
  },
}
