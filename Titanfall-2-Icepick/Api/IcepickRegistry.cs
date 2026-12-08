using Microsoft.Win32;
using System;
using System.IO;

namespace Icepick.Api
{
	public class IcepickRegistry
	{
		private const string RegistrySubKey = @"SOFTWARE\TitanfallIcepick";
		private const string GameLocationKey = "InstallPath";
		private const string DisableCrashReportsKey = "DisableCrashReports";
		private const string EnableDeveloperModeKey = "EnableDeveloperMode";

		private const string RespawnRegistrySubKey = @"SOFTWARE\Respawn\Titanfall2";
		private const string RespawnInstallDirKey = "Install Dir";
		private const string GameExecutable = "Titanfall2.exe";

		public static void WriteValue( string keyName, object value )
		{
			RegistryKey key = Registry.CurrentUser.CreateSubKey( RegistrySubKey, RegistryKeyPermissionCheck.ReadWriteSubTree );
			key.SetValue( keyName, value );
			key.Close();
		}

		public static T ReadValue<T>( string keyName )
		{
			RegistryKey key = Registry.CurrentUser.OpenSubKey( RegistrySubKey );
			T value = default(T);
			if ( key != null )
			{
				object val = key.GetValue( keyName );
				if ( val != null )
				{
					value = (T)val;
				}
			}

			key?.Close();
			return value;
		}

		public static void ClearRegistry()
		{
			RegistryKey key = Registry.CurrentUser.OpenSubKey( RegistrySubKey );
			if ( key != null )
			{
				key.Close();
				Registry.CurrentUser.DeleteSubKey( RegistrySubKey );
			}
		}

		public static void WriteGameInstallPath( string path )
		{
			WriteValue( GameLocationKey, path );
		}

		public static string ReadGameInstallPath()
		{
			string path = ReadValue<string>( GameLocationKey );
			if ( File.Exists( path ) )
			{
				return path;
			}
			else
            {
				return null;
            }
		}

		public static void WriteDisableCrashReports( bool disableCrashReports )
		{
			WriteValue( DisableCrashReportsKey, disableCrashReports ? 1 : 0 );
		}

		public static bool ReadDisableCrashReports()
		{
			return ReadValue<int>( DisableCrashReportsKey ) == 1 ? true : false;
		}

		public static void WriteEnableDeveloperMode(bool enableDeveloperMode)
		{
			WriteValue(EnableDeveloperModeKey, enableDeveloperMode ? 1 : 0);
		}

		public static bool ReadEnableDeveloperMode()
		{
			return ReadValue<int>(EnableDeveloperModeKey) == 1 ? true : false;
		}

		public static string AttemptReadRespawnRegistryPath()
		{
			// Look in both the 64-bit and 32-bit registry views, so this works whichever way the launcher is built
			// and whichever way the game's installer wrote the key.
			foreach ( RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 } )
			{
				try
				{
					using ( RegistryKey baseKey = RegistryKey.OpenBaseKey( RegistryHive.LocalMachine, view ) )
					using ( RegistryKey key = baseKey.OpenSubKey( RespawnRegistrySubKey ) )
					{
						string value = key?.GetValue( RespawnInstallDirKey ) as string;
						if ( !string.IsNullOrEmpty( value ) )
						{
							string gamePath = Path.Combine( value, GameExecutable );
							if ( File.Exists( gamePath ) )
							{
								return gamePath;
							}
						}
					}
				}
				catch ( Exception )
				{
					// Key missing or not readable in this view - try the next one
				}
			}
			return null;
		}
	}
}
