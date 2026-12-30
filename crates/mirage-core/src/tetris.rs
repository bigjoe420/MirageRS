//! Deterministic Tetris state machine for the game-lure ghost tool.
//! Pure grid logic with no IO: the session layer renders the board and
//! decides when a cleared target releases a canary prize.

use crate::rng::SeedRng;

pub const WIDTH: usize = 10;
pub const HEIGHT: usize = 20;
pub const DEFAULT_TARGET_LINES: u32 = 4;
const MAX_UNKNOWN_MOVE_ECHO_CHARS: usize = 32;

pub const ACTIONS: [&str; 6] = ["left", "right", "rotate", "drop", "status", "reset"];

const SHAPES: [&[(i32, i32)]; 7] = [
    &[(0, 1), (1, 1), (2, 1), (3, 1)], // I
    &[(1, 0), (2, 0), (1, 1), (2, 1)], // O
    &[(1, 0), (0, 1), (1, 1), (2, 1)], // T
    &[(1, 0), (2, 0), (0, 1), (1, 1)], // S
    &[(0, 0), (1, 0), (1, 1), (2, 1)], // Z
    &[(0, 0), (0, 1), (1, 1), (2, 1)], // J
    &[(2, 0), (0, 1), (1, 1), (2, 1)], // L
];

#[derive(Clone)]
pub struct TetrisGame {
    board: [[bool; WIDTH]; HEIGHT],
    kind: usize,
    rot: usize,
    x: i32,
    y: i32,
    rng: SeedRng,
    target_lines: u32,
    lines: u32,
    topped_out: bool,
}

impl TetrisGame {
    pub fn new(seed: u64, target_lines: u32) -> Self {
        let mut rng = SeedRng::from_seed(seed);
        let kind = rng.range(7) as usize;
        let mut game = TetrisGame {
            board: [[false; WIDTH]; HEIGHT],
            kind,
            rot: 0,
            x: 3,
            y: 0,
            rng,
            target_lines: target_lines.max(1),
            lines: 0,
            topped_out: false,
        };
        game.spawn();
        game
    }

    pub fn lines(&self) -> u32 {
        self.lines
    }

    pub fn target_lines(&self) -> u32 {
        self.target_lines
    }

    pub fn is_cleared(&self) -> bool {
        self.lines >= self.target_lines
    }

    pub fn topped_out(&self) -> bool {
        self.topped_out
    }

    fn cells(&self, rot: usize, dx: i32, dy: i32) -> [(i32, i32); 4] {
        let mut out = [(0, 0); 4];
        for (i, &(bx, by)) in SHAPES[self.kind].iter().enumerate() {
            let (mut cx, mut cy) = (bx, by);
            for _ in 0..(rot % 4) {
                let next_x = 3 - cy;
                cy = cx;
                cx = next_x;
            }
            out[i] = (cx + self.x + dx, cy + self.y + dy);
        }
        out
    }

    fn fits(&self, rot: usize, dx: i32, dy: i32) -> bool {
        self.cells(rot, dx, dy).iter().all(|&(x, y)| {
            x >= 0
                && x < WIDTH as i32
                && y < HEIGHT as i32
                && (y < 0 || !self.board[y as usize][x as usize])
        })
    }

    fn spawn(&mut self) {
        self.kind = self.rng.range(7) as usize;
        self.rot = 0;
        self.x = 3;
        self.y = 0;
        if !self.fits(0, 0, 0) {
            self.topped_out = true;
        }
    }

    fn lock_piece(&mut self) {
        for &(x, y) in &self.cells(self.rot, 0, 0) {
            if x >= 0 && x < WIDTH as i32 && y >= 0 && y < HEIGHT as i32 {
                self.board[y as usize][x as usize] = true;
            }
        }
        let mut row = HEIGHT as i32 - 1;
        while row >= 0 {
            let full = self.board[row as usize].iter().all(|&cell| cell);
            if full {
                for r in (1..=row as usize).rev() {
                    self.board[r] = self.board[r - 1];
                }
                self.board[0] = [false; WIDTH];
                self.lines += 1;
            } else {
                row -= 1;
            }
        }
        self.spawn();
    }

    /// Apply one move and return a short human-readable note about it.
    /// Unknown or impossible moves never lock a piece or panic.
    pub fn apply(&mut self, action: &str) -> String {
        let normalized = action.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "left" if !self.topped_out => {
                if self.fits(self.rot, -1, 0) {
                    self.x -= 1;
                    "moved left".to_string()
                } else {
                    "left blocked by wall or stack".to_string()
                }
            }
            "right" if !self.topped_out => {
                if self.fits(self.rot, 1, 0) {
                    self.x += 1;
                    "moved right".to_string()
                } else {
                    "right blocked by wall or stack".to_string()
                }
            }
            "rotate" if !self.topped_out => {
                if self.fits((self.rot + 1) % 4, 0, 0) {
                    self.rot = (self.rot + 1) % 4;
                    "rotated clockwise".to_string()
                } else {
                    "rotation blocked".to_string()
                }
            }
            "drop" if !self.topped_out => {
                let mut dropped = 0;
                while self.fits(self.rot, 0, 1) {
                    self.y += 1;
                    dropped += 1;
                }
                self.lock_piece();
                format!("hard dropped {dropped} rows and locked piece")
            }
            "status" => "status check; board unchanged".to_string(),
            "reset" => {
                self.board = [[false; WIDTH]; HEIGHT];
                self.lines = 0;
                self.topped_out = false;
                self.spawn();
                "drill board reset".to_string()
            }
            _ if self.topped_out => {
                "stack topped out; send move=\"reset\" to restart the drill".to_string()
            }
            _ => {
                let echo: String = action.chars().take(MAX_UNKNOWN_MOVE_ECHO_CHARS).collect();
                format!("unknown move {echo:?}; use left, right, rotate, drop, status, reset")
            }
        }
    }

    pub fn render(&self) -> String {
        let mut grid = self.board;
        if !self.topped_out {
            for &(x, y) in &self.cells(self.rot, 0, 0) {
                if x >= 0 && x < WIDTH as i32 && y >= 0 && y < HEIGHT as i32 {
                    grid[y as usize][x as usize] = true;
                }
            }
        }
        let mut out = String::with_capacity(HEIGHT * (WIDTH + 4) + 80);
        out.push_str(&format!(
            "lines: {}/{}  status: {}\n",
            self.lines,
            self.target_lines,
            if self.is_cleared() {
                "target_cleared"
            } else if self.topped_out {
                "topped_out"
            } else {
                "playing"
            }
        ));
        out.push('+');
        out.push_str(&"-".repeat(WIDTH));
        out.push_str("+\n");
        for row in &grid {
            out.push('|');
            for &cell in row {
                out.push(if cell { '#' } else { '.' });
            }
            out.push_str("|\n");
        }
        out.push('+');
        out.push_str(&"-".repeat(WIDTH));
        out.push('+');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_produces_identical_sequences_and_states() {
        let mut a = TetrisGame::new(7, 4);
        let mut b = TetrisGame::new(7, 4);
        for action in ["left", "rotate", "drop", "right", "drop", "rotate", "drop"] {
            assert_eq!(a.apply(action), b.apply(action));
            assert_eq!(a.render(), b.render());
        }
    }

    #[test]
    fn completed_rows_clear_and_reach_target() {
        let mut game = TetrisGame::new(3, 2);
        for _ in 0..2 {
            game.board[HEIGHT - 1] = [true; WIDTH];
            for cell in &mut game.board[HEIGHT - 1][3..7] {
                *cell = false;
            }
            game.kind = 0;
            game.rot = 0;
            game.x = 3;
            game.y = HEIGHT as i32 - 2;
            game.apply("drop");
        }
        assert_eq!(game.lines(), 2);
        assert!(game.is_cleared());
    }

    #[test]
    fn walls_block_horizontal_moves_and_invalid_input_is_safe() {
        let mut game = TetrisGame::new(11, 4);
        for _ in 0..20 {
            game.apply("left");
        }
        assert!(game.apply("left").contains("blocked"));
        let before = game.render();
        assert!(game.apply("fly_up").contains("unknown move"));
        assert_eq!(game.render(), before);
    }

    #[test]
    fn unknown_move_echo_is_capped_to_32_chars_and_utf8_safe() {
        let mut game = TetrisGame::new(11, 4);
        let long = "a".repeat(5000);
        let note = game.apply(&long);
        assert!(note.contains(&format!("unknown move {:?};", &long[..32])));
        assert!(!note.contains(&"a".repeat(33)));
        let wide = "\u{1f680}".repeat(200);
        let wide_note = game.apply(&wide);
        assert!(wide_note.chars().count() < 100);
    }

    #[test]
    fn overflow_tops_out_and_reset_recovers() {
        let mut game = TetrisGame::new(5, 4);
        for _ in 0..80 {
            game.apply("drop");
            if game.topped_out() {
                break;
            }
        }
        assert!(game.topped_out());
        game.apply("reset");
        assert!(!game.topped_out());
        assert_eq!(game.lines(), 0);
    }
}
