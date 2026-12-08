//go:build windows

package browser

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// tieToParent puts the browser in a job object that Windows ends when STG
// exits, however STG exits. Without it, closing the console window kills STG
// at once and leaves the browser running out of sight, holding the profile.
// The returned function ends the job, and with it anything still in it.
func tieToParent(pid int) func() {
	none := func() {}
	if pid <= 0 {
		return none
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return none
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return none
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		windows.CloseHandle(job)
		return none
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		windows.CloseHandle(job)
		return none
	}
	// The handle stays open for as long as the browser should live.
	return func() { windows.CloseHandle(job) }
}
