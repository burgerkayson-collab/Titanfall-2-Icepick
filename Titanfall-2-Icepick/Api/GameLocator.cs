using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Icepick.Api
{
	/// <summary>
	/// Finds Titanfall2.exe. Checks, in order: the folder the user picked themselves, the Respawn installer
	/// registry key, the default EA app / Origin install folders, then every Steam library folder.
	/// </summary>
	public static class GameLocator
	{
		public const string GameExecutable = "Titanfall2.exe";

		private const string SteamLibraryFile = @"steamapps\libraryfolders.vdf";
		private const string SteamGameFolder = @"steamapps\common\Titanfall2";

		/// <summary>The first existing Titanfall2.exe found, or null.</summary>
		public static string FindGameExecutable()
		{
			foreach ( string candidate in EnumerateCandidates() )
			{
				if ( !string.IsNullOrEmpty( candidate ) && File.Exists( candidate ) )
				{
					return candidate;
				}
			}
			return null;
		}

		/// <summary>A folder worth opening the "select game" dialog in.</summary>
		public static string SuggestedBrowseFolder()
		{
			foreach ( string candidate in EnumerateCandidates() )
			{
				if ( string.IsNullOrEmpty( candidate ) )
				{
					continue;
				}
				string folder = Path.GetDirectoryName( candidate );
				if ( !string.IsNullOrEmpty( folder ) && Directory.Exists( folder ) )
				{
					return folder;
				}
			}
			return Environment.GetFolderPath( Environment.SpecialFolder.ProgramFiles );
		}

		private static IEnumerable<string> EnumerateCandidates()
		{
			// The user's own choice always wins (this is only non-null if that file still exists)
			yield return IcepickRegistry.ReadGameInstallPath();

			yield return IcepickRegistry.AttemptReadRespawnRegistryPath();

			// EA app installs to "EA Games"; Origin used "Origin Games". Check both Program Files folders.
			string[] programFiles =
			{
				Environment.GetFolderPath( Environment.SpecialFolder.ProgramFiles ),
				Environment.GetFolderPath( Environment.SpecialFolder.ProgramFilesX86 ),
			};
			string[] publisherFolders = { "EA Games", "Origin Games" };
			foreach ( string pf in programFiles )
			{
				if ( string.IsNullOrEmpty( pf ) )
				{
					continue;
				}
				foreach ( string publisher in publisherFolders )
				{
					yield return Path.Combine( pf, publisher, "Titanfall2", GameExecutable );
				}
			}

			foreach ( string library in GetSteamLibraryFolders() )
			{
				yield return Path.Combine( library, SteamGameFolder, GameExecutable );
			}
		}

		private static List<string> GetSteamLibraryFolders()
		{
			List<string> libraries = new List<string>();

			string steamPath = ReadSteamInstallPath();
			if ( string.IsNullOrEmpty( steamPath ) )
			{
				return libraries;
			}
			libraries.Add( steamPath );

			try
			{
				string vdfPath = Path.Combine( steamPath, SteamLibraryFile );
				if ( File.Exists( vdfPath ) )
				{
					// libraryfolders.vdf lists extra libraries as   "path"   "D:\\SteamLibrary"
					foreach ( Match match in Regex.Matches( File.ReadAllText( vdfPath ), "\"path\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase ) )
					{
						string library = match.Groups[ 1 ].Value.Replace( @"\\", @"\" );
						if ( !libraries.Contains( library, StringComparer.OrdinalIgnoreCase ) )
						{
							libraries.Add( library );
						}
					}
				}
			}
			catch ( Exception )
			{
				// An unreadable or odd-looking file just means we won't find extra libraries
			}

			return libraries;
		}

		private static string ReadSteamInstallPath()
		{
			try
			{
				using ( RegistryKey key = Registry.CurrentUser.OpenSubKey( @"SOFTWARE\Valve\Steam" ) )
				{
					string path = key?.GetValue( "SteamPath" ) as string;
					if ( !string.IsNullOrEmpty( path ) )
					{
						return path.Replace( '/', '\\' );
					}
				}

				using ( RegistryKey baseKey = RegistryKey.OpenBaseKey( RegistryHive.LocalMachine, RegistryView.Registry32 ) )
				using ( RegistryKey key = baseKey.OpenSubKey( @"SOFTWARE\Valve\Steam" ) )
				{
					return key?.GetValue( "InstallPath" ) as string;
				}
			}
			catch ( Exception )
			{
				return null;
			}
		}
	}
}
