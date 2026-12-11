//! The looping chiptune of the help. Synthesised by code, no audio file.
//! Windows plays it through `PlaySoundW`; elsewhere `pw-cat` or `aplay` is used
//! and, without one of them, the help is simply silent.

use zerostack_cardputer3d::chiptune::{self, Track};

/// The samples of the track, for the effects that show the sound.
pub fn samples() -> &'static [i16] {
    chiptune::pcm(Track::Demo)
}

/// Plays until dropped.
pub struct Music {
    #[cfg(not(windows))]
    _player: chiptune::Music,
}

impl Music {
    #[cfg(not(windows))]
    pub fn start() -> Option<Music> {
        chiptune::Music::start(Track::Demo, 0.0).map(|player| Music { _player: player })
    }

    #[cfg(windows)]
    pub fn start() -> Option<Music> {
        use std::sync::OnceLock;
        use windows_sys::Win32::Media::Audio::{
            PlaySoundW, SND_ASYNC, SND_LOOP, SND_MEMORY, SND_NODEFAULT,
        };
        // Windows reads the buffer while it plays, so it lives as long as the
        // program.
        static WAV: OnceLock<Vec<u8>> = OnceLock::new();
        let wav = WAV.get_or_init(|| chiptune::wav(samples()));
        // SAFETY: with SND_MEMORY the first argument points to a complete WAV
        // file, which is never freed.
        let started = unsafe {
            PlaySoundW(
                wav.as_ptr().cast(),
                std::ptr::null_mut(),
                SND_MEMORY | SND_ASYNC | SND_LOOP | SND_NODEFAULT,
            )
        };
        (started != 0).then_some(Music {})
    }
}

#[cfg(windows)]
impl Drop for Music {
    fn drop(&mut self) {
        // SAFETY: a null sound stops whatever this process is playing.
        unsafe {
            windows_sys::Win32::Media::Audio::PlaySoundW(std::ptr::null(), std::ptr::null_mut(), 0);
        }
    }
}
