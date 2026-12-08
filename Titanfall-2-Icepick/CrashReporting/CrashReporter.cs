using System;
using System.IO;

namespace Icepick.CrashReporting
{
	/// <summary>
	/// Watches the folder the SDK writes crash dumps to and tells the user where a new one landed.
	/// Dumps stay on this machine: nothing is uploaded anywhere. (Earlier versions posted them, plus a
	/// persistent machine ID, to a third-party error-tracking project - that has been removed.)
	/// </summary>
	public static class CrashReporter
	{
		public delegate void DumpSavedDelegate(string name, string path);
		public static event DumpSavedDelegate OnCrashDumpSaved;

		private static FileSystemWatcher _watcher;

		public static void StartWatching()
		{
			string crashDumpsPath = Path.Combine( AppDomain.CurrentDomain.BaseDirectory, "data", "crash_dumps" );
			if( !Directory.Exists( crashDumpsPath ) )
			{
				Directory.CreateDirectory( crashDumpsPath );
			}

			_watcher = new FileSystemWatcher();
			_watcher.Path = crashDumpsPath;
			_watcher.NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.FileName;
			_watcher.Filter = "*.dmp";
			_watcher.Created += OnDumpCreated;
			_watcher.EnableRaisingEvents = true;
		}

		private static void OnDumpCreated(object source, FileSystemEventArgs e)
		{
			if (Api.IcepickRegistry.ReadDisableCrashReports())
			{
				return;
			}

			OnCrashDumpSaved?.Invoke(e.Name, e.FullPath);
		}
	}
}
